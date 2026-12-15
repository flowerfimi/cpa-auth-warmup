package warmup

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"cpa-auth-warmup/internal/abi"
)

const (
	autoWarmup5hHardCooldown     = 4*time.Hour + 30*time.Minute
	autoWarmupWeeklyHardCooldown = 24 * time.Hour
	defaultWindowDuration        = 5 * time.Hour
	defaultWeeklyWindowDuration  = 7 * 24 * time.Hour
	quotaCacheTTL                = 60 * time.Second
	usageFetchTimeout            = 12 * time.Second
	maxConcurrentQuotaFetches    = 4
	defaultScanStagger           = 300 * time.Millisecond
	defaultPostWarmupDelay       = 3 * time.Second
	defaultPostManualDelay       = 2 * time.Second
)

// AutoWarmupStatus is exposed in GET /auths and POST /auto-warmup responses.
type AutoWarmupStatus struct {
	Enabled         bool   `json:"enabled"`
	Model           string `json:"model"`
	ReasoningEffort string `json:"reasoning_effort"`
	Prompt          string `json:"prompt,omitempty"`
	DelaySeconds    int    `json:"delay_seconds"`
	ScanMinutes     int    `json:"scan_minutes"`
	LastScanAt      string `json:"last_scan_at,omitempty"`
}

// QuotaStatus is attached per Codex OAuth auth item in GET /auths.
type QuotaStatus struct {
	HasPrimaryWindow      bool   `json:"has_primary_window"`
	WindowActive          bool   `json:"window_active"`
	PrimaryUsedPercent    int    `json:"primary_used_percent"`
	PrimaryResetAt        string `json:"primary_reset_at,omitempty"`
	HasSecondaryWindow    bool   `json:"has_secondary_window"`
	SecondaryWindowActive bool   `json:"secondary_window_active"`
	SecondaryUsedPercent  int    `json:"secondary_used_percent"`
	SecondaryResetAt      string `json:"secondary_reset_at,omitempty"`
	Allowed               bool   `json:"allowed"`
	LimitReached          bool   `json:"limit_reached"`
	NextAutoWarmupAt      string `json:"next_auto_warmup_at,omitempty"`
	LastAutoWarmupAt      string `json:"last_auto_warmup_at,omitempty"`
	LastAutoWarmupOK      bool   `json:"last_auto_warmup_ok,omitempty"`
	LastAutoWarmupError   string `json:"last_auto_warmup_error,omitempty"`
	LastCheckedAt         string `json:"last_checked_at,omitempty"`
	CheckError            string `json:"check_error,omitempty"`
}

// UsageFetcherFunc fetches a WhamUsageSnapshot for a single auth_index.
type UsageFetcherFunc func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error)

// TriggerFunc executes a single warmup request via Handler.Trigger.
type TriggerFunc func(authIndex, model, reasoningEffort, prompt string) TriggerResponse

type accountScheduleState struct {
	notOAuth              bool
	hasQuota              bool
	seenFiveHourWindow    bool
	seenWeeklyWindow      bool
	hasPrimaryWindow      bool
	windowActive          bool
	primaryUsedPercent    int
	primaryResetAt        time.Time
	hasSecondaryWindow    bool
	secondaryWindowActive bool
	secondaryUsedPct      int
	secondaryResetAt      time.Time
	allowed               bool
	limitReached          bool
	nextAutoWarmupAt      time.Time
	last5hWarmupAt        time.Time
	lastWeeklyWarmupAt    time.Time
	lastAutoWarmupAt      time.Time
	lastAutoWarmupOK      bool
	lastAutoWarmupError   string
	lastCheckedAt         time.Time
	checkError            string
	consecutiveErrors     int
	backoffUntil          time.Time
}

// Scheduler manages event-driven post-5h-reset auto-warmups and cached Codex quota snapshots.
type Scheduler struct {
	mu                     sync.Mutex
	cfg                    Config
	enabled                bool
	model                  string
	reasoningEffort        string
	prompt                 string
	delaySeconds           int
	scanInterval           time.Duration
	lastScanAt             time.Time
	states                 map[string]*accountScheduleState
	refreshing             map[string]bool
	quotaSem               chan struct{}
	authClient             HostAuthClient
	usageFetcher           UsageFetcherFunc
	triggerFn              TriggerFunc
	now                    func() time.Time
	stagger                time.Duration
	postWarmupRefreshDelay time.Duration
	postManualRefreshDelay time.Duration

	cancel  context.CancelFunc
	wakeup  chan struct{}
	wg      sync.WaitGroup
	stopped bool
}

// NewScheduler creates a Scheduler wired to authClient, usageClient, and triggerFn.
func NewScheduler(cfg Config, authClient HostAuthClient, usageClient HostUsageClient, triggerFn TriggerFunc) *Scheduler {
	var fetcher UsageFetcherFunc
	if usageClient != nil {
		fetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return FetchCodexUsage(usageClient, authIndex, userAgent, originator, timeout)
		}
	}
	return &Scheduler{
		cfg:                    cfg,
		enabled:                cfg.AutoWarmupEnabled,
		model:                  cfg.DefaultModel,
		reasoningEffort:        cfg.DefaultReasoningEffort,
		prompt:                 firstNonEmpty(cfg.Prompt, FixedPrompt),
		delaySeconds:           cfg.AutoWarmupDelaySeconds,
		scanInterval:           time.Duration(cfg.AutoWarmupScanMinutes) * time.Minute,
		states:                 make(map[string]*accountScheduleState),
		refreshing:             make(map[string]bool),
		quotaSem:               make(chan struct{}, maxConcurrentQuotaFetches),
		authClient:             authClient,
		usageFetcher:           fetcher,
		triggerFn:              triggerFn,
		now:                    time.Now,
		stagger:                defaultScanStagger,
		postWarmupRefreshDelay: defaultPostWarmupDelay,
		postManualRefreshDelay: defaultPostManualDelay,
		wakeup:                 make(chan struct{}, 1),
	}
}

// ApplyConfig applies plugin.register / plugin.reconfigure settings and starts or stops the worker loop.
func (s *Scheduler) ApplyConfig(cfg Config) {
	s.mu.Lock()
	s.cfg = cfg
	s.enabled = cfg.AutoWarmupEnabled
	s.model = firstNonEmpty(cfg.DefaultModel, DefaultModel)
	s.reasoningEffort = firstNonEmpty(cfg.DefaultReasoningEffort, DefaultReasoningEffort)
	s.prompt = firstNonEmpty(cfg.Prompt, FixedPrompt)
	s.delaySeconds = cfg.AutoWarmupDelaySeconds
	if s.delaySeconds < MinAutoWarmupDelaySeconds {
		s.delaySeconds = DefaultAutoWarmupDelaySeconds
	}
	scanMinutes := cfg.AutoWarmupScanMinutes
	if scanMinutes < MinAutoWarmupScanMinutes {
		scanMinutes = DefaultAutoWarmupScanMinutes
	}
	s.scanInterval = time.Duration(scanMinutes) * time.Minute
	shouldRun := s.enabled && !s.stopped
	s.mu.Unlock()

	if shouldRun {
		s.ensureStarted()
		s.signalWakeup()
	} else {
		s.stopLoopOnly()
	}
}

// SetRuntime updates runtime auto-warmup settings from POST /auto-warmup.
func (s *Scheduler) SetRuntime(enabled *bool, model, reasoningEffort, prompt string, delaySeconds *int, scanMinutes *int, scanNow bool) AutoWarmupStatus {
	s.mu.Lock()
	if enabled != nil {
		s.enabled = *enabled
	}
	if m := strings.TrimSpace(model); m != "" {
		s.model = m
	}
	if eff := strings.ToLower(strings.TrimSpace(reasoningEffort)); eff != "" {
		s.reasoningEffort = eff
	}
	if p := strings.TrimSpace(prompt); p != "" {
		s.prompt = p
	}
	timingChanged := false
	if delaySeconds != nil {
		d := *delaySeconds
		if d < MinAutoWarmupDelaySeconds {
			d = MinAutoWarmupDelaySeconds
		} else if d > MaxAutoWarmupDelaySeconds {
			d = MaxAutoWarmupDelaySeconds
		}
		s.delaySeconds = d
		newDelay := time.Duration(d) * time.Second
		for _, st := range s.states {
			if st.hasQuota {
				if next := computeNextFromState(st, newDelay); !next.IsZero() {
					st.nextAutoWarmupAt = next
				}
			}
		}
		timingChanged = true
	}
	if scanMinutes != nil {
		m := *scanMinutes
		if m < MinAutoWarmupScanMinutes {
			m = MinAutoWarmupScanMinutes
		} else if m > MaxAutoWarmupScanMinutes {
			m = MaxAutoWarmupScanMinutes
		}
		s.scanInterval = time.Duration(m) * time.Minute
		timingChanged = true
	}
	shouldRun := s.enabled && !s.stopped
	status := s.statusLocked()
	s.mu.Unlock()

	if shouldRun {
		s.ensureStarted()
		if scanNow || timingChanged || (enabled != nil && *enabled) {
			s.signalWakeup()
		}
	} else {
		s.stopLoopOnly()
	}
	return status
}

// Status returns the current AutoWarmupStatus snapshot.
func (s *Scheduler) Status() AutoWarmupStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *Scheduler) statusLocked() AutoWarmupStatus {
	scanMins := int(s.scanInterval / time.Minute)
	if scanMins < MinAutoWarmupScanMinutes {
		scanMins = DefaultAutoWarmupScanMinutes
	}
	st := AutoWarmupStatus{
		Enabled:         s.enabled,
		Model:           s.model,
		ReasoningEffort: s.reasoningEffort,
		Prompt:          firstNonEmpty(s.prompt, FixedPrompt),
		DelaySeconds:    s.delaySeconds,
		ScanMinutes:     scanMins,
	}
	if !s.lastScanAt.IsZero() {
		st.LastScanAt = s.lastScanAt.Format(time.RFC3339)
	}
	return st
}

// QuotaFor returns a copy of the cached QuotaStatus for authIndex, or nil if unavailable/non-OAuth.
func (s *Scheduler) QuotaFor(authIndex string) *QuotaStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.states[authIndex]
	if !ok || st.notOAuth || (!st.hasQuota && st.checkError == "" && st.lastAutoWarmupAt.IsZero()) {
		return nil
	}

	out := &QuotaStatus{
		HasPrimaryWindow:      st.hasPrimaryWindow,
		WindowActive:          st.windowActive,
		PrimaryUsedPercent:    st.primaryUsedPercent,
		HasSecondaryWindow:    st.hasSecondaryWindow,
		SecondaryWindowActive: st.secondaryWindowActive,
		SecondaryUsedPercent:  st.secondaryUsedPct,
		Allowed:               st.allowed,
		LimitReached:          st.limitReached,
		LastAutoWarmupOK:      st.lastAutoWarmupOK,
		LastAutoWarmupError:   st.lastAutoWarmupError,
		CheckError:            st.checkError,
	}
	if !st.primaryResetAt.IsZero() {
		out.PrimaryResetAt = st.primaryResetAt.Format(time.RFC3339)
	}
	if !st.secondaryResetAt.IsZero() {
		out.SecondaryResetAt = st.secondaryResetAt.Format(time.RFC3339)
	}
	if s.enabled && !st.nextAutoWarmupAt.IsZero() {
		out.NextAutoWarmupAt = st.nextAutoWarmupAt.Format(time.RFC3339)
	}
	if !st.lastAutoWarmupAt.IsZero() {
		out.LastAutoWarmupAt = st.lastAutoWarmupAt.Format(time.RFC3339)
	}
	if !st.lastCheckedAt.IsZero() {
		out.LastCheckedAt = st.lastCheckedAt.Format(time.RFC3339)
	}
	return out
}

// RefreshQuotasAsync launches non-blocking, deduplicated, bounded-concurrency quota refreshes
// for enabled Codex OAuth auths whose cache is missing or older than quotaCacheTTL.
// Returns true if any refresh is currently in-flight.
func (s *Scheduler) RefreshQuotasAsync(auths []abi.HostAuthFileEntry) bool {
	if s == nil || s.usageFetcher == nil {
		return false
	}
	now := s.now()

	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return false
	}
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	delay := time.Duration(s.delaySeconds) * time.Second

	var toFetch []string
	for _, f := range auths {
		if !IsCodexAuth(f) || f.Disabled {
			continue
		}
		idx := authIndexOf(f)
		if idx == "" {
			continue
		}
		if s.refreshing[idx] {
			continue
		}
		st := s.states[idx]
		if st != nil && st.notOAuth {
			continue
		}
		if st != nil && !st.lastCheckedAt.IsZero() && now.Sub(st.lastCheckedAt) < quotaCacheTTL {
			continue
		}
		s.refreshing[idx] = true
		s.wg.Add(1)
		toFetch = append(toFetch, idx)
	}
	anyRefreshing := len(s.refreshing) > 0
	s.mu.Unlock()

	for _, idx := range toFetch {
		authIdx := idx
		go func() {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.refreshing, authIdx)
				s.mu.Unlock()
			}()

			s.quotaSem <- struct{}{}
			defer func() { <-s.quotaSem }()

			s.mu.Lock()
			stopped := s.stopped
			s.mu.Unlock()
			if stopped {
				return
			}

			snap, err := s.usageFetcher(authIdx, usageUA, usageOriginator, timeout)
			s.recordUsageResult(authIdx, snap, err, s.now(), delay)
		}()
	}

	return anyRefreshing
}

// EnsureFreshQuotas synchronously populates cached quota snapshots for enabled Codex OAuth auths.
func (s *Scheduler) EnsureFreshQuotas(auths []abi.HostAuthFileEntry) {
	if s == nil || s.usageFetcher == nil {
		return
	}
	now := s.now()
	s.mu.Lock()
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	delay := time.Duration(s.delaySeconds) * time.Second
	var toFetch []abi.HostAuthFileEntry
	for _, f := range auths {
		if !IsCodexAuth(f) || f.Disabled {
			continue
		}
		idx := authIndexOf(f)
		if idx == "" {
			continue
		}
		st := s.states[idx]
		if st != nil && st.notOAuth {
			continue
		}
		if st != nil && !st.lastCheckedAt.IsZero() && now.Sub(st.lastCheckedAt) < quotaCacheTTL {
			continue
		}
		toFetch = append(toFetch, f)
	}
	s.mu.Unlock()

	for _, f := range toFetch {
		idx := authIndexOf(f)
		snap, err := s.usageFetcher(idx, usageUA, usageOriginator, timeout)
		s.recordUsageResult(idx, snap, err, s.now(), delay)
	}
}

// SchedulePostManualRefresh refreshes a single Codex account's usage ~2s after a successful manual warmup.
func (s *Scheduler) SchedulePostManualRefresh(authIndex string) {
	if s == nil || s.usageFetcher == nil || strings.TrimSpace(authIndex) == "" {
		return
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	delay := s.postManualRefreshDelay
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	warmupDelay := time.Duration(s.delaySeconds) * time.Second
	s.mu.Unlock()

	go func() {
		if delay > 0 {
			time.Sleep(delay)
		}
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		if stopped {
			return
		}
		snap, err := s.usageFetcher(authIndex, usageUA, usageOriginator, timeout)
		s.recordUsageResult(authIndex, snap, err, s.now(), warmupDelay)
	}()
}

// Stop permanently halts the background goroutine (idempotent; called on plugin.quiesce / plugin.shutdown / cliproxyPluginShutdown).
func (s *Scheduler) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.stopped = true
	cancel := s.cancel
	s.cancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

func (s *Scheduler) stopLoopOnly() {
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

func (s *Scheduler) ensureStarted() {
	s.mu.Lock()
	if s.cancel != nil || s.stopped {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	go s.runLoop(ctx)
}

func (s *Scheduler) signalWakeup() {
	select {
	case s.wakeup <- struct{}{}:
	default:
	}
}

func (s *Scheduler) runLoop(ctx context.Context) {
	defer s.wg.Done()

	for {
		if ctx.Err() != nil {
			return
		}

		nextWake := s.RunOnce(ctx)
		waitDur := time.Until(nextWake)
		if waitDur < time.Second {
			waitDur = time.Second
		}

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.wakeup:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// RunOnce executes a single scan and auto-warmup evaluation pass and returns the next recommended wakeup time.
func (s *Scheduler) RunOnce(ctx context.Context) time.Time {
	now := s.now()

	s.mu.Lock()
	enabled := s.enabled
	model := s.model
	effort := s.reasoningEffort
	prompt := firstNonEmpty(s.prompt, FixedPrompt)
	delay := time.Duration(s.delaySeconds) * time.Second
	scanInterval := s.scanInterval
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	stagger := s.stagger
	postDelay := s.postWarmupRefreshDelay
	s.lastScanAt = now
	s.mu.Unlock()

	if scanInterval <= 0 {
		scanInterval = DefaultAutoWarmupScanMinutes * time.Minute
	}
	nextWake := now.Add(scanInterval)

	if !enabled || s.authClient == nil || s.usageFetcher == nil {
		return nextWake
	}

	files, err := s.authClient.ListAuthFiles()
	if err != nil {
		return now.Add(5 * time.Minute)
	}

	for i, f := range files {
		if ctx.Err() != nil {
			return nextWake
		}
		if !IsCodexAuth(f) || f.Disabled {
			continue
		}
		idx := authIndexOf(f)
		if idx == "" {
			continue
		}

		if i > 0 && stagger > 0 {
			if !sleepCtx(ctx, stagger) {
				return nextWake
			}
		}

		s.mu.Lock()
		st := s.getOrCreateStateLocked(idx)
		if st.notOAuth {
			s.mu.Unlock()
			continue
		}
		// Skip querying if in error backoff.
		if !st.backoffUntil.IsZero() && s.now().Before(st.backoffUntil) {
			if st.backoffUntil.Before(nextWake) {
				nextWake = st.backoffUntil
			}
			s.mu.Unlock()
			continue
		}
		// Skip re-querying if we already know the next scheduled reset hasn't arrived yet
		// and we checked recently.
		curNow := s.now()
		if st.hasQuota && !st.nextAutoWarmupAt.IsZero() && curNow.Before(st.nextAutoWarmupAt) && curNow.Sub(st.lastCheckedAt) < scanInterval {
			if st.nextAutoWarmupAt.Before(nextWake) {
				nextWake = st.nextAutoWarmupAt
			}
			s.mu.Unlock()
			continue
		}
		s.mu.Unlock()

		snap, errFetch := s.usageFetcher(idx, usageUA, usageOriginator, timeout)
		checkTime := s.now()
		s.recordUsageResult(idx, snap, errFetch, checkTime, delay)

		if errFetch != nil {
			if errors.Is(errFetch, ErrNotOAuth) {
				continue
			}
			s.mu.Lock()
			st := s.getOrCreateStateLocked(idx)
			st.consecutiveErrors++
			st.backoffUntil = checkTime.Add(backoffDuration(st.consecutiveErrors))
			if st.backoffUntil.Before(nextWake) {
				nextWake = st.backoffUntil
			}
			s.mu.Unlock()
			continue
		}

		fiveHour, weekly := snap.NormalizedWindows()
		active5h := IsWindowActive(fiveHour, checkTime)
		activeWeekly := IsWindowActive(weekly, checkTime)

		s.mu.Lock()
		st = s.getOrCreateStateLocked(idx)
		has5h := fiveHour != nil || st.seenFiveHourWindow
		hasWeekly := weekly != nil || st.seenWeeklyWindow

		need5h := ((has5h && !active5h) || (!has5h && !hasWeekly)) &&
			(st.last5hWarmupAt.IsZero() || checkTime.Sub(st.last5hWarmupAt) >= autoWarmup5hHardCooldown)
		needWeekly := (hasWeekly && !activeWeekly) &&
			(st.lastWeeklyWarmupAt.IsZero() || checkTime.Sub(st.lastWeeklyWarmupAt) >= autoWarmupWeeklyHardCooldown)

		eligible := snap.EligibleForWarmup(f)
		inBackoff := !st.backoffUntil.IsZero() && checkTime.Before(st.backoffUntil)
		scheduledNext := st.nextAutoWarmupAt
		if inBackoff && st.backoffUntil.Before(nextWake) {
			nextWake = st.backoffUntil
		}
		s.mu.Unlock()

		if !eligible || (!need5h && !needWeekly) || inBackoff {
			if !scheduledNext.IsZero() && scheduledNext.After(checkTime) && scheduledNext.Before(nextWake) {
				nextWake = scheduledNext
			}
			// If CPA still has a future cooldown retry timestamp, wake right after it expires
			// instead of sleeping for the entire scanInterval (e.g. 60m).
			if IsEffectivelyUnavailable(f, checkTime) {
				if retryAt, ok := ParseNextRetryAfter(f); ok && retryAt.After(checkTime) {
					wakeAt := retryAt.Add(delay)
					if wakeAt.Before(nextWake) {
						nextWake = wakeAt
					}
					s.mu.Lock()
					curSt := s.getOrCreateStateLocked(idx)
					exhaustedWeekly := curSt.hasSecondaryWindow && curSt.secondaryUsedPct >= 100
					if !exhaustedWeekly && (curSt.nextAutoWarmupAt.IsZero() || wakeAt.Before(curSt.nextAutoWarmupAt)) {
						curSt.nextAutoWarmupAt = wakeAt
					}
					s.mu.Unlock()
				}
			}
			continue
		}

		if s.triggerFn == nil {
			continue
		}

		// Clear CPA's stale in-memory cooldown state before triggering if raw f.Unavailable is true.
		if f.Unavailable && s.authClient != nil {
			_ = s.authClient.ResetCooldown(idx)
		}

		// Trigger through the exact same Handler.Trigger pipeline.
		resp := s.triggerFn(idx, model, effort, prompt)
		afterTrigger := s.now()

		s.mu.Lock()
		st = s.getOrCreateStateLocked(idx)
		st.lastAutoWarmupAt = afterTrigger
		st.lastAutoWarmupOK = resp.OK
		st.lastAutoWarmupError = resp.Error
		if resp.OK {
			st.consecutiveErrors = 0
			st.backoffUntil = time.Time{}
			if need5h {
				st.last5hWarmupAt = afterTrigger
			}
			if needWeekly {
				st.lastWeeklyWarmupAt = afterTrigger
			}
			provisionalDur := defaultWindowDuration
			if !has5h && hasWeekly {
				provisionalDur = defaultWeeklyWindowDuration
			}
			provisionalNext := afterTrigger.Add(provisionalDur + delay)
			st.nextAutoWarmupAt = provisionalNext
			if provisionalNext.Before(nextWake) {
				nextWake = provisionalNext
			}
		} else {
			st.consecutiveErrors++
			st.backoffUntil = afterTrigger.Add(backoffDuration(st.consecutiveErrors))
			if st.backoffUntil.Before(nextWake) {
				nextWake = st.backoffUntil
			}
		}
		s.mu.Unlock()

		// Re-query usage once shortly after a successful auto-warmup so the card reflects the exact new reset times.
		if resp.OK {
			if postDelay > 0 && !sleepCtx(ctx, postDelay) {
				return nextWake
			}
			if postSnap, errPost := s.usageFetcher(idx, usageUA, usageOriginator, timeout); errPost == nil {
				postTime := s.now()
				s.recordUsageResult(idx, postSnap, nil, postTime, delay)
				s.mu.Lock()
				if postNext := s.getOrCreateStateLocked(idx).nextAutoWarmupAt; !postNext.IsZero() && postNext.After(postTime) && postNext.Before(nextWake) {
					nextWake = postNext
				}
				s.mu.Unlock()
			}
		}
	}

	return nextWake
}

func (s *Scheduler) recordUsageResult(authIndex string, snap *WhamUsageSnapshot, err error, now time.Time, delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.getOrCreateStateLocked(authIndex)
	st.lastCheckedAt = now

	if err != nil {
		if errors.Is(err, ErrNotOAuth) {
			st.notOAuth = true
			st.checkError = ""
			return
		}
		st.checkError = truncateRunes(err.Error(), 180)
		return
	}

	fiveHour, weekly := snap.NormalizedWindows()

	st.notOAuth = false
	st.hasQuota = true
	st.checkError = ""
	st.allowed = snap.Allowed
	st.limitReached = snap.LimitReached

	if fiveHour != nil {
		st.seenFiveHourWindow = true
		st.hasPrimaryWindow = true
		st.windowActive = IsWindowActive(fiveHour, now)
		st.primaryUsedPercent = fiveHour.UsedPercent
		if fiveHour.ResetAt > 0 {
			st.primaryResetAt = time.Unix(fiveHour.ResetAt, 0)
		} else {
			st.primaryResetAt = time.Time{}
		}
	} else {
		st.hasPrimaryWindow = st.seenFiveHourWindow
		st.windowActive = false
		st.primaryUsedPercent = 0
		st.primaryResetAt = time.Time{}
	}

	if weekly != nil {
		st.seenWeeklyWindow = true
		st.hasSecondaryWindow = true
		st.secondaryWindowActive = IsWindowActive(weekly, now)
		st.secondaryUsedPct = weekly.UsedPercent
		if weekly.ResetAt > 0 {
			st.secondaryResetAt = time.Unix(weekly.ResetAt, 0)
		} else {
			st.secondaryResetAt = time.Time{}
		}
	} else {
		st.hasSecondaryWindow = st.seenWeeklyWindow
		st.secondaryWindowActive = false
		st.secondaryUsedPct = 0
		st.secondaryResetAt = time.Time{}
	}

	st.nextAutoWarmupAt = computeNextFromState(st, delay)
}

// computeNextFromState computes the next scheduled warmup timestamp across all 4 exhaustion cases:
//  1. Neither exhausted: min(active5h ? 5hReset+delay, activeWeekly ? weeklyReset+delay)
//  2. Only 5h exhausted: 5hReset + delay (wait for 5h refresh so one request warms both)
//  3. Only weekly exhausted: weeklyReset + delay (never fire 429s at 5h reset while weekly is 100%)
//  4. Both exhausted: max(5hReset, weeklyReset) + delay
func computeNextFromState(st *accountScheduleState, delay time.Duration) time.Time {
	exhausted5h := st.hasPrimaryWindow && st.primaryUsedPercent >= 100
	exhaustedWeekly := st.hasSecondaryWindow && st.secondaryUsedPct >= 100

	var reset5h, resetWeekly time.Time
	if !st.primaryResetAt.IsZero() {
		reset5h = st.primaryResetAt.Add(delay)
	}
	if !st.secondaryResetAt.IsZero() {
		resetWeekly = st.secondaryResetAt.Add(delay)
	}

	switch {
	case exhausted5h && exhaustedWeekly:
		if reset5h.IsZero() {
			return resetWeekly
		}
		if resetWeekly.IsZero() || reset5h.After(resetWeekly) {
			return reset5h
		}
		return resetWeekly
	case exhausted5h:
		if !reset5h.IsZero() {
			return reset5h
		}
		return resetWeekly
	case exhaustedWeekly:
		return resetWeekly
	default:
		// If the account is allowed and already has an idle 5h or weekly window needing warmup,
		// do not display a misleading far-future reset (e.g. 6-day weekly reset) as next_auto_warmup_at.
		if st.allowed && !st.limitReached {
			idle5h := st.hasPrimaryWindow && !st.windowActive
			idleWeekly := st.hasSecondaryWindow && !st.secondaryWindowActive
			if idle5h || idleWeekly {
				return time.Time{}
			}
		}
		var best time.Time
		if st.windowActive && !reset5h.IsZero() {
			best = reset5h
		}
		if st.secondaryWindowActive && !resetWeekly.IsZero() {
			if best.IsZero() || resetWeekly.Before(best) {
				best = resetWeekly
			}
		}
		return best
	}
}

func effectiveUsageTimeout(cfgTimeout time.Duration) time.Duration {
	if cfgTimeout <= 0 || cfgTimeout > usageFetchTimeout {
		return usageFetchTimeout
	}
	return cfgTimeout
}

func (s *Scheduler) getOrCreateStateLocked(authIndex string) *accountScheduleState {
	st, ok := s.states[authIndex]
	if !ok {
		st = &accountScheduleState{}
		s.states[authIndex] = st
	}
	return st
}

func authIndexOf(f abi.HostAuthFileEntry) string {
	if idx := strings.TrimSpace(f.AuthIndex); idx != "" {
		return idx
	}
	return strings.TrimSpace(f.ID)
}

func backoffDuration(consecutiveErrors int) time.Duration {
	switch {
	case consecutiveErrors <= 1:
		return 5 * time.Minute
	case consecutiveErrors == 2:
		return 15 * time.Minute
	default:
		return 30 * time.Minute
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
