package warmup

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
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
	minForceRefreshInterval      = 5 * time.Second
	usageFetchTimeout            = 12 * time.Second
	maxConcurrentQuotaFetches    = 4
	defaultScanStagger           = 300 * time.Millisecond
	defaultTriggerStaggerMin     = 20 * time.Second
	defaultTriggerStaggerMax     = 60 * time.Second
	maxTransientCycleFailures    = 3

	pauseReasonTokenRevoked      = "登录令牌已失效或被吊销（请重新登录，更换令牌后自动恢复）"
	pauseReasonTransientFailures = "连续 3 次临时失败，本轮周期暂停（5 小时后自动恢复，或手动预热成功/窗口激活后立即恢复）"
)

// AutoWarmupStatus is exposed in GET /auths and POST /auto-warmup responses.
type AutoWarmupStatus struct {
	Enabled         bool   `json:"enabled"`
	Model           string `json:"model"`
	ReasoningEffort string `json:"reasoning_effort"`
	Prompt          string `json:"prompt,omitempty"`
	DelaySeconds    int    `json:"delay_seconds"`
	JitterSeconds   int    `json:"jitter_seconds"`
	ScanMinutes     int    `json:"scan_minutes"`
	LastScanAt      string `json:"last_scan_at,omitempty"`
}

// QuotaStatus is attached per Codex OAuth auth item in GET /auths.
type QuotaStatus struct {
	HasPrimaryWindow          bool   `json:"has_primary_window"`
	WindowActive              bool   `json:"window_active"`
	PrimaryUsedPercent        int    `json:"primary_used_percent"`
	PrimaryResetAt            string `json:"primary_reset_at,omitempty"`
	HasSecondaryWindow        bool   `json:"has_secondary_window"`
	SecondaryWindowActive     bool   `json:"secondary_window_active"`
	SecondaryUsedPercent      int    `json:"secondary_used_percent"`
	SecondaryResetAt          string `json:"secondary_reset_at,omitempty"`
	Allowed                   bool   `json:"allowed"`
	LimitReached              bool   `json:"limit_reached"`
	NextAutoWarmupAt          string `json:"next_auto_warmup_at,omitempty"`
	LastAutoWarmupAt          string `json:"last_auto_warmup_at,omitempty"`
	LastAutoWarmupOK          bool   `json:"last_auto_warmup_ok,omitempty"`
	LastAutoWarmupError       string `json:"last_auto_warmup_error,omitempty"`
	LastAutoWarmupErrorCode   string `json:"last_auto_warmup_error_code,omitempty"`
	LastAutoWarmupErrorHint   string `json:"last_auto_warmup_error_hint,omitempty"`
	LastAutoWarmupErrorDetail string `json:"last_auto_warmup_error_detail,omitempty"`
	LastCheckedAt             string `json:"last_checked_at,omitempty"`
	CheckError                string `json:"check_error,omitempty"`
	CheckErrorHint            string `json:"check_error_hint,omitempty"`
	CheckErrorDetail          string `json:"check_error_detail,omitempty"`
	AuthRevoked               bool   `json:"auth_revoked,omitempty"`
	BackoffUntil              string `json:"backoff_until,omitempty"`
	RateLimitUntil            string `json:"rate_limit_until,omitempty"`
	AutoWarmupPaused          bool   `json:"auto_warmup_paused,omitempty"`
	AutoWarmupPauseReason     string `json:"auto_warmup_pause_reason,omitempty"`
	AutoWarmupWaitReason      string `json:"auto_warmup_wait_reason,omitempty"`
}

// UsageFetcherFunc fetches a WhamUsageSnapshot for a single auth_index.
type UsageFetcherFunc func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error)

// TriggerFunc executes a single warmup request via Handler.Trigger.
type TriggerFunc func(authIndex, model, reasoningEffort, prompt string) TriggerResponse

// LoggerFunc emits structured lifecycle log entries (e.g. via CPA's host.log callback).
type LoggerFunc func(level, message string, fields map[string]any)

type schedulerSettings struct {
	enabled         bool
	model           string
	reasoningEffort string
	prompt          string
	delaySeconds    int
	jitterSeconds   int
	scanMinutes     int
}

func extractSchedulerSettings(cfg Config) schedulerSettings {
	delaySeconds, jitterSeconds, scanMinutes := normalizeAutoWarmupTiming(
		cfg.AutoWarmupDelaySeconds,
		cfg.AutoWarmupJitterSeconds,
		cfg.AutoWarmupScanMinutes,
	)
	return schedulerSettings{
		enabled:         cfg.AutoWarmupEnabled,
		model:           firstNonEmpty(cfg.DefaultModel, DefaultModel),
		reasoningEffort: strings.ToLower(firstNonEmpty(cfg.DefaultReasoningEffort, DefaultReasoningEffort)),
		prompt:          firstNonEmpty(cfg.Prompt, DefaultPrompt),
		delaySeconds:    delaySeconds,
		jitterSeconds:   jitterSeconds,
		scanMinutes:     scanMinutes,
	}
}

type quotaSnapSig struct {
	hasQuota           bool
	allowed            bool
	limitReached       bool
	primaryUsed        int
	primaryResetUnix   int64
	secondaryUsed      int
	secondaryResetUnix int64
}

type accountScheduleState struct {
	notOAuth                   bool
	hasQuota                   bool
	seenFiveHourWindow         bool
	seenWeeklyWindow           bool
	hasPrimaryWindow           bool
	windowActive               bool
	primaryUsedPercent         int
	primaryResetAt             time.Time
	hasSecondaryWindow         bool
	secondaryWindowActive      bool
	secondaryUsedPct           int
	secondaryResetAt           time.Time
	jitterOffset               time.Duration
	jitterRolled               bool
	allowed                    bool
	limitReached               bool
	nextAutoWarmupAt           time.Time
	last5hWarmupAt             time.Time
	lastWeeklyWarmupAt         time.Time
	lastAutoWarmupAt           time.Time
	lastAutoWarmupOK           bool
	lastAutoWarmupError        string
	lastAutoWarmupErrorCode    string
	lastAutoWarmupErrorHint    string
	lastAutoWarmupErrorDetail  string
	lastCheckedAt              time.Time
	checkError                 string
	checkErrorHint             string
	checkErrorDetail           string
	authRevoked                bool
	revokedTokenFP             string
	lastTokenFP                string
	lastAccountID              string
	lastPlanType               string
	lastModTime                string
	lastDisabled               bool
	pausedReason               string
	pausedAt                   time.Time
	cycleRetryCount            int
	consecutiveErrors          int
	backoffUntil               time.Time
	rateLimitUntil             time.Time
	rateLimitSnap              quotaSnapSig
	rateLimitObservedExhausted bool
}

// Scheduler manages event-driven post-5h/weekly-reset auto-warmups and cached Codex quota snapshots.
type Scheduler struct {
	mu                sync.Mutex
	cfg               Config
	lastConfig        schedulerSettings
	enabled           bool
	model             string
	reasoningEffort   string
	prompt            string
	delaySeconds      int
	jitterSeconds     int
	scanInterval      time.Duration
	lastScanAt        time.Time
	states            map[string]*accountScheduleState
	refreshing        map[string]bool
	quotaSem          chan struct{}
	authClient        HostAuthClient
	usageFetcher      UsageFetcherFunc
	identityFn        func(authIndex string) AuthIdentity
	triggerFn         TriggerFunc
	logger            LoggerFunc
	now               func() time.Time
	randDur           func(min, max time.Duration) time.Duration
	stagger           time.Duration
	triggerStaggerMin time.Duration
	triggerStaggerMax time.Duration

	cancel       context.CancelFunc
	loopDone     chan struct{}
	wakeup       chan struct{}
	refreshCount int
	refreshDone  chan struct{}
	wg           sync.WaitGroup
	paused       bool
	stopped      bool
}

// NewScheduler creates a Scheduler wired to authClient, usageClient, and triggerFn.
func NewScheduler(cfg Config, authClient HostAuthClient, usageClient HostUsageClient, triggerFn TriggerFunc) *Scheduler {
	var fetcher UsageFetcherFunc
	var idFn func(string) AuthIdentity
	if usageClient != nil {
		fetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return FetchCodexUsage(usageClient, authIndex, userAgent, originator, timeout)
		}
		idFn = func(authIndex string) AuthIdentity {
			return ReadAuthIdentity(usageClient, authIndex)
		}
	}
	settings := extractSchedulerSettings(cfg)
	return &Scheduler{
		cfg:               cfg,
		lastConfig:        settings,
		enabled:           settings.enabled,
		model:             settings.model,
		reasoningEffort:   settings.reasoningEffort,
		prompt:            settings.prompt,
		delaySeconds:      settings.delaySeconds,
		jitterSeconds:     settings.jitterSeconds,
		scanInterval:      time.Duration(settings.scanMinutes) * time.Minute,
		states:            make(map[string]*accountScheduleState),
		refreshing:        make(map[string]bool),
		quotaSem:          make(chan struct{}, maxConcurrentQuotaFetches),
		authClient:        authClient,
		usageFetcher:      fetcher,
		identityFn:        idFn,
		triggerFn:         triggerFn,
		now:               time.Now,
		randDur:           cryptoRandDuration,
		stagger:           defaultScanStagger,
		triggerStaggerMin: defaultTriggerStaggerMin,
		triggerStaggerMax: defaultTriggerStaggerMax,
		wakeup:            make(chan struct{}, 1),
	}
}

// SetLogger installs an optional structured logger for scheduler lifecycle events.
func (s *Scheduler) SetLogger(fn LoggerFunc) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.logger = fn
	s.mu.Unlock()
}

func (s *Scheduler) logInfo(event string, fields map[string]any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	fn := s.logger
	s.mu.Unlock()
	if fn == nil {
		return
	}
	out := make(map[string]any, len(fields)+1)
	out["event"] = event
	for k, v := range fields {
		out[k] = v
	}
	fn("info", "auto-warmup scheduler "+event, out)
}

// ApplyConfig applies plugin.register settings and starts or stops the worker loop.
func (s *Scheduler) ApplyConfig(cfg Config) {
	s.applyConfig(cfg, false)
}

// Reconfigure applies only fields changed relative to the last applied config,
// preserving runtime overrides for unchanged fields and resuming if paused by quiesce.
func (s *Scheduler) Reconfigure(cfg Config) {
	s.applyConfig(cfg, true)
}

func (s *Scheduler) applyConfig(cfg Config, reconfigure bool) {
	next := extractSchedulerSettings(cfg)
	nextScanInterval := time.Duration(next.scanMinutes) * time.Minute

	s.mu.Lock()
	prev := s.lastConfig
	wasPaused := s.paused

	effectiveChanged := false
	timingChanged := false
	jitterChanged := false

	if !reconfigure {
		if s.jitterSeconds != next.jitterSeconds {
			jitterChanged = true
			timingChanged = true
		}
		if s.delaySeconds != next.delaySeconds {
			timingChanged = true
		}
		s.enabled = next.enabled
		s.model = next.model
		s.reasoningEffort = next.reasoningEffort
		s.prompt = next.prompt
		s.delaySeconds = next.delaySeconds
		s.jitterSeconds = next.jitterSeconds
		s.scanInterval = nextScanInterval
	} else {
		if next.enabled != prev.enabled && s.enabled != next.enabled {
			s.enabled = next.enabled
			effectiveChanged = true
		}
		if next.model != prev.model && s.model != next.model {
			s.model = next.model
			effectiveChanged = true
		}
		if next.reasoningEffort != prev.reasoningEffort && s.reasoningEffort != next.reasoningEffort {
			s.reasoningEffort = next.reasoningEffort
			effectiveChanged = true
		}
		if next.prompt != prev.prompt && s.prompt != next.prompt {
			s.prompt = next.prompt
			effectiveChanged = true
		}
		if next.delaySeconds != prev.delaySeconds && s.delaySeconds != next.delaySeconds {
			s.delaySeconds = next.delaySeconds
			timingChanged = true
			effectiveChanged = true
		}
		if next.jitterSeconds != prev.jitterSeconds && s.jitterSeconds != next.jitterSeconds {
			s.jitterSeconds = next.jitterSeconds
			jitterChanged = true
			timingChanged = true
			effectiveChanged = true
		}
		if next.scanMinutes != prev.scanMinutes && s.scanInterval != nextScanInterval {
			s.scanInterval = nextScanInterval
			timingChanged = true
			effectiveChanged = true
		}
	}

	if jitterChanged {
		s.rerollJitterLocked()
	}
	if timingChanged {
		s.recomputeNextWarmupsLocked(time.Duration(s.delaySeconds) * time.Second)
	}

	s.cfg = cfg
	s.lastConfig = next
	s.paused = false

	enabled := s.enabled
	model := s.model
	delaySeconds := s.delaySeconds
	jitterSeconds := s.jitterSeconds
	scanMinutes := int(s.scanInterval / time.Minute)
	stopped := s.stopped
	shouldRun := s.enabled && !s.stopped && !s.paused
	var (
		startCtx context.Context
		prevDone chan struct{}
		loopDone chan struct{}
		started  bool
	)
	if shouldRun {
		startCtx, prevDone, loopDone, started = s.startLoopLocked()
		if !started && (!reconfigure || effectiveChanged) {
			s.signalWakeup()
		}
	} else {
		loopDone, _ = s.detachLoopLocked()
	}
	s.mu.Unlock()

	eventName := "register"
	if reconfigure {
		eventName = "reconfigure"
	}

	if shouldRun {
		if started {
			go s.runLoop(startCtx, prevDone, loopDone)
		}
		if !reconfigure || effectiveChanged || (wasPaused && started) {
			s.logInfo(eventName, map[string]any{
				"enabled":        enabled,
				"delay_seconds":  delaySeconds,
				"jitter_seconds": jitterSeconds,
				"scan_minutes":   scanMinutes,
				"model":          model,
				"restarted":      wasPaused && started,
			})
		}
	} else {
		if loopDone != nil {
			<-loopDone
		}
		if !reconfigure || effectiveChanged {
			s.logInfo(eventName, map[string]any{
				"enabled": enabled,
				"stopped": stopped,
			})
		}
	}
}

// SetRuntime updates runtime auto-warmup settings from POST /auto-warmup.
func (s *Scheduler) SetRuntime(enabled *bool, model, reasoningEffort, prompt string, delaySeconds *int, jitterSeconds *int, scanMinutes *int, scanNow bool) AutoWarmupStatus {
	s.mu.Lock()
	changed := false
	if enabled != nil && s.enabled != *enabled {
		s.enabled = *enabled
		changed = true
	}
	if m := strings.TrimSpace(model); m != "" && s.model != m {
		s.model = m
		changed = true
	}
	if eff := strings.ToLower(strings.TrimSpace(reasoningEffort)); eff != "" && s.reasoningEffort != eff {
		s.reasoningEffort = eff
		changed = true
	}
	if p := strings.TrimSpace(prompt); p != "" && s.prompt != p {
		s.prompt = p
		changed = true
	}
	timingChanged := false
	if delaySeconds != nil {
		d := *delaySeconds
		if d < MinAutoWarmupDelaySeconds {
			d = MinAutoWarmupDelaySeconds
		} else if d > MaxAutoWarmupDelaySeconds {
			d = MaxAutoWarmupDelaySeconds
		}
		if s.delaySeconds != d {
			s.delaySeconds = d
			timingChanged = true
			changed = true
		}
	}
	if jitterSeconds != nil {
		j := *jitterSeconds
		if j < MinAutoWarmupJitterSeconds {
			j = MinAutoWarmupJitterSeconds
		} else if j > MaxAutoWarmupJitterSeconds {
			j = MaxAutoWarmupJitterSeconds
		}
		if s.jitterSeconds != j {
			s.jitterSeconds = j
			s.rerollJitterLocked()
			timingChanged = true
			changed = true
		}
	}
	if timingChanged {
		s.recomputeNextWarmupsLocked(time.Duration(s.delaySeconds) * time.Second)
	}
	if scanMinutes != nil {
		m := *scanMinutes
		if m < MinAutoWarmupScanMinutes {
			m = MinAutoWarmupScanMinutes
		} else if m > MaxAutoWarmupScanMinutes {
			m = MaxAutoWarmupScanMinutes
		}
		nextScan := time.Duration(m) * time.Minute
		if s.scanInterval != nextScan {
			s.scanInterval = nextScan
			timingChanged = true
			changed = true
		}
	}
	shouldRun := s.enabled && !s.stopped && !s.paused
	paused := s.paused
	stopped := s.stopped
	status := s.statusLocked()
	var (
		startCtx context.Context
		prevDone chan struct{}
		loopDone chan struct{}
		started  bool
	)
	if shouldRun {
		startCtx, prevDone, loopDone, started = s.startLoopLocked()
		if !started && (scanNow || timingChanged || (enabled != nil && *enabled)) {
			s.signalWakeup()
		}
	} else {
		loopDone, _ = s.detachLoopLocked()
	}
	s.mu.Unlock()

	if started {
		go s.runLoop(startCtx, prevDone, loopDone)
	} else if !shouldRun && loopDone != nil {
		<-loopDone
	}
	if changed {
		s.logInfo("runtime", map[string]any{
			"enabled":        status.Enabled,
			"delay_seconds":  status.DelaySeconds,
			"jitter_seconds": status.JitterSeconds,
			"scan_minutes":   status.ScanMinutes,
			"model":          status.Model,
			"paused":         paused,
			"stopped":        stopped,
		})
	}
	return status
}

func (s *Scheduler) rerollJitterLocked() {
	for _, st := range s.states {
		st.jitterOffset = s.rollJitterLocked()
		st.jitterRolled = true
	}
}

func (s *Scheduler) recomputeNextWarmupsLocked(baseDelay time.Duration) {
	for _, st := range s.states {
		if st.hasQuota && !st.authRevoked && !st.lastDisabled {
			s.ensureJitterLocked(st)
			st.nextAutoWarmupAt = computeNextFromState(st, baseDelay+st.jitterOffset)
			if !st.rateLimitUntil.IsZero() && (st.nextAutoWarmupAt.IsZero() || st.nextAutoWarmupAt.Before(st.rateLimitUntil)) {
				st.nextAutoWarmupAt = st.rateLimitUntil
			}
		}
	}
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
		Prompt:          firstNonEmpty(s.prompt, DefaultPrompt),
		DelaySeconds:    s.delaySeconds,
		JitterSeconds:   s.jitterSeconds,
		ScanMinutes:     scanMins,
	}
	if !s.lastScanAt.IsZero() {
		st.LastScanAt = s.lastScanAt.Format(time.RFC3339)
	}
	return st
}

// QuotaFor returns a copy of the cached QuotaStatus for authIndex, or nil if unavailable/non-OAuth.
func (s *Scheduler) QuotaFor(authIndex string) *QuotaStatus {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.states[authIndex]
	if !ok || st.notOAuth || (!st.hasQuota && st.checkError == "" && st.lastAutoWarmupAt.IsZero() && st.pausedReason == "" && !st.authRevoked && st.rateLimitUntil.IsZero()) {
		return nil
	}

	out := &QuotaStatus{
		HasPrimaryWindow:          st.hasPrimaryWindow,
		WindowActive:              st.windowActive,
		PrimaryUsedPercent:        st.primaryUsedPercent,
		HasSecondaryWindow:        st.hasSecondaryWindow,
		SecondaryWindowActive:     st.secondaryWindowActive,
		SecondaryUsedPercent:      st.secondaryUsedPct,
		Allowed:                   st.allowed,
		LimitReached:              st.limitReached,
		LastAutoWarmupOK:          st.lastAutoWarmupOK,
		LastAutoWarmupError:       st.lastAutoWarmupError,
		LastAutoWarmupErrorCode:   st.lastAutoWarmupErrorCode,
		LastAutoWarmupErrorHint:   st.lastAutoWarmupErrorHint,
		LastAutoWarmupErrorDetail: st.lastAutoWarmupErrorDetail,
		CheckError:                st.checkError,
		CheckErrorHint:            st.checkErrorHint,
		CheckErrorDetail:          st.checkErrorDetail,
		AuthRevoked:               st.authRevoked,
		AutoWarmupPaused:          st.authRevoked || st.pausedReason != "",
		AutoWarmupPauseReason:     st.pausedReason,
	}
	if !st.primaryResetAt.IsZero() {
		out.PrimaryResetAt = st.primaryResetAt.Format(time.RFC3339)
	}
	if !st.secondaryResetAt.IsZero() {
		out.SecondaryResetAt = st.secondaryResetAt.Format(time.RFC3339)
	}
	if !st.backoffUntil.IsZero() && st.backoffUntil.After(now) {
		out.BackoffUntil = st.backoffUntil.Format(time.RFC3339)
	}
	if !st.rateLimitUntil.IsZero() && st.rateLimitUntil.After(now) {
		out.RateLimitUntil = st.rateLimitUntil.Format(time.RFC3339)
	}
	if s.enabled && !out.AutoWarmupPaused && !st.lastDisabled {
		if !st.nextAutoWarmupAt.IsZero() {
			out.NextAutoWarmupAt = st.nextAutoWarmupAt.Format(time.RFC3339)
		}
		out.AutoWarmupWaitReason = computeWaitReasonLocked(st, now)
	}
	if !st.lastAutoWarmupAt.IsZero() {
		out.LastAutoWarmupAt = st.lastAutoWarmupAt.Format(time.RFC3339)
	}
	if !st.lastCheckedAt.IsZero() {
		out.LastCheckedAt = st.lastCheckedAt.Format(time.RFC3339)
	}
	return out
}

func computeWaitReasonLocked(st *accountScheduleState, now time.Time) string {
	if st.hasQuota && st.hasSecondaryWindow && st.secondaryUsedPct >= 100 {
		if !st.secondaryResetAt.IsZero() {
			return fmt.Sprintf("周限额已耗尽，等待 %s 重置", st.secondaryResetAt.Format("01-02 15:04"))
		}
		return "周限额已耗尽，等待重置"
	}
	if st.hasQuota && st.hasPrimaryWindow && st.primaryUsedPercent >= 100 {
		if !st.primaryResetAt.IsZero() {
			return fmt.Sprintf("5h 限额已耗尽，等待 %s 重置", st.primaryResetAt.Format("01-02 15:04"))
		}
		return "5h 限额已耗尽，等待重置"
	}
	if st.hasQuota && (!st.allowed || st.limitReached) {
		return "上游暂不允许请求或已达限额"
	}
	if !st.rateLimitUntil.IsZero() && st.rateLimitUntil.After(now) {
		return fmt.Sprintf("429 限流退避中，预计 %s 后重试（期间继续巡检额度）", st.rateLimitUntil.Format("01-02 15:04"))
	}
	if !st.backoffUntil.IsZero() && st.backoffUntil.After(now) {
		return fmt.Sprintf("瞬态异常退避中，预计 %s 后重试", st.backoffUntil.Format("01-02 15:04"))
	}
	if st.hasQuota && st.hasSecondaryWindow && !st.secondaryWindowActive &&
		!st.lastWeeklyWarmupAt.IsZero() && now.Sub(st.lastWeeklyWarmupAt) < autoWarmupWeeklyHardCooldown {
		return fmt.Sprintf("周窗口硬冷却保护中，截止 %s", st.lastWeeklyWarmupAt.Add(autoWarmupWeeklyHardCooldown).Format("01-02 15:04"))
	}
	idle5h := (st.hasPrimaryWindow && !st.windowActive) || (!st.hasPrimaryWindow && !st.hasSecondaryWindow)
	if st.hasQuota && idle5h && !st.last5hWarmupAt.IsZero() && now.Sub(st.last5hWarmupAt) < autoWarmup5hHardCooldown {
		return fmt.Sprintf("5h 硬冷却保护中，截止 %s", st.last5hWarmupAt.Add(autoWarmup5hHardCooldown).Format("01-02 15:04"))
	}
	return ""
}

// RecordOptimisticWarmupSuccess advances cached window state locally after a successful warmup
// without making any follow-up wham/usage call.
func (s *Scheduler) RecordOptimisticWarmupSuccess(authIndex string, at time.Time) {
	if s == nil || strings.TrimSpace(authIndex) == "" {
		return
	}
	if at.IsZero() {
		at = s.now()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.getOrCreateStateLocked(authIndex)
	st.authRevoked = false
	st.revokedTokenFP = ""
	st.pausedReason = ""
	st.pausedAt = time.Time{}
	st.cycleRetryCount = 0
	st.consecutiveErrors = 0
	st.backoffUntil = time.Time{}
	st.rateLimitUntil = time.Time{}
	st.rateLimitSnap = quotaSnapSig{}
	st.rateLimitObservedExhausted = false
	st.checkError = ""
	st.checkErrorHint = ""
	st.checkErrorDetail = ""
	st.hasQuota = true
	st.allowed = true
	st.limitReached = false

	// Optimistically activate whichever window was idle (or default 5h if brand new).
	if st.hasPrimaryWindow || !st.hasSecondaryWindow {
		st.hasPrimaryWindow = true
		st.seenFiveHourWindow = true
		if !st.windowActive || !st.primaryResetAt.After(at) {
			st.windowActive = true
			st.primaryResetAt = at.Add(defaultWindowDuration)
		}
	}
	if st.hasSecondaryWindow && (!st.secondaryWindowActive || !st.secondaryResetAt.After(at)) {
		st.secondaryWindowActive = true
		st.secondaryResetAt = at.Add(defaultWeeklyWindowDuration)
	}

	st.jitterOffset = s.rollJitterLocked()
	st.jitterRolled = true
	baseDelay := time.Duration(s.delaySeconds) * time.Second
	st.nextAutoWarmupAt = computeNextFromState(st, baseDelay+st.jitterOffset)
}

func (s *Scheduler) readIdentity(authIndex string) AuthIdentity {
	s.mu.Lock()
	fn := s.identityFn
	s.mu.Unlock()
	if fn == nil {
		return AuthIdentity{}
	}
	return fn(authIndex)
}

// RecordAuthRevoked trips the 401/403 circuit breaker for authIndex until the token changes on disk.
func (s *Scheduler) RecordAuthRevoked(authIndex, reason string) {
	if s == nil || strings.TrimSpace(authIndex) == "" {
		return
	}
	id := s.readIdentity(authIndex)
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.getOrCreateStateLocked(authIndex)
	st.authRevoked = true
	st.revokedTokenFP = firstNonEmpty(id.TokenFP, st.lastTokenFP)
	if id.TokenFP != "" {
		st.lastTokenFP = id.TokenFP
	}
	if id.AccountID != "" {
		st.lastAccountID = id.AccountID
	}
	if id.PlanType != "" {
		st.lastPlanType = id.PlanType
	}
	st.pausedReason = pauseReasonTokenRevoked
	if st.pausedAt.IsZero() {
		st.pausedAt = now
	}
	st.nextAutoWarmupAt = time.Time{}
	if trimmed := strings.TrimSpace(reason); trimmed != "" {
		if len(trimmed) > len(st.checkErrorDetail) {
			st.checkErrorDetail = truncateRunes(trimmed, maxDetailRunes)
		}
		if st.checkError == "" {
			st.checkError = truncateRunes(trimmed, maxErrorSummaryRunes)
		}
	}
	if st.checkErrorHint == "" {
		st.checkErrorHint = "请在 CPA 中重新登录并替换该账号的 OAuth 凭证；更换令牌后会自动恢复。"
	}
}

// RecordRateLimit records a 429 / usage_limit_* response under rateLimitUntil so periodic
// wham/usage probes continue detecting early resets while warmup triggers wait.
// Returns the scheduled resume time, or zero if authIndex is empty.
func (s *Scheduler) RecordRateLimit(authIndex, detail, fallbackRetryAfter string) time.Time {
	if s == nil {
		return time.Time{}
	}
	idx := strings.TrimSpace(authIndex)
	if idx == "" {
		return time.Time{}
	}
	now := s.now()
	parsedReset := parseParsedError(detail).resolveResetTime(now)
	fallbackReset, hasFallback := parseRFC3339Time(fallbackRetryAfter)

	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.getOrCreateStateLocked(idx)
	s.ensureJitterLocked(st)
	delay := time.Duration(s.delaySeconds)*time.Second + st.jitterOffset

	var resumeAt time.Time
	switch {
	case !parsedReset.IsZero() && parsedReset.After(now):
		resumeAt = parsedReset.Add(delay)
	case hasFallback && fallbackReset.After(now):
		resumeAt = fallbackReset.Add(delay)
	default:
		if computed := computeNextFromState(st, delay); !computed.IsZero() && computed.After(now) {
			resumeAt = computed
		} else {
			resumeAt = now.Add(15 * time.Minute)
		}
	}

	st.rateLimitUntil = resumeAt
	st.rateLimitSnap = snapshotSigFromState(st)
	st.rateLimitObservedExhausted = st.hasQuota && (!st.allowed || st.limitReached ||
		(st.hasPrimaryWindow && st.primaryUsedPercent >= 100) ||
		(st.hasSecondaryWindow && st.secondaryUsedPct >= 100))
	st.nextAutoWarmupAt = resumeAt
	return resumeAt
}

// PruneRemoved deletes cached states for credentials absent from a full auth list,
// skipping any auth_index currently executing an async quota refresh.
func (s *Scheduler) PruneRemoved(auths []abi.HostAuthFileEntry) {
	if s == nil {
		return
	}
	present := make(map[string]struct{}, len(auths))
	for _, f := range auths {
		if !IsCodexAuth(f) {
			continue
		}
		if idx := authIndexOf(f); idx != "" {
			present[idx] = struct{}{}
		}
	}

	s.mu.Lock()
	for idx := range s.states {
		if _, ok := present[idx]; ok || s.refreshing[idx] {
			continue
		}
		delete(s.states, idx)
	}
	s.mu.Unlock()
}

func (s *Scheduler) observeDisabledState(idx string, disabled bool) (reenabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.states[idx]
	if disabled {
		if st != nil {
			st.lastDisabled = true
			st.nextAutoWarmupAt = time.Time{}
		}
		return false
	}
	if st != nil && st.lastDisabled {
		st.lastDisabled = false
		st.backoffUntil = time.Time{}
		st.rateLimitUntil = time.Time{}
		st.rateLimitSnap = quotaSnapSig{}
		st.rateLimitObservedExhausted = false
		st.cycleRetryCount = 0
		st.consecutiveErrors = 0
		if !st.authRevoked {
			st.pausedReason = ""
			st.pausedAt = time.Time{}
			st.checkError = ""
			st.checkErrorHint = ""
			st.checkErrorDetail = ""
		}
		return true
	}
	return false
}

// syncAuthIdentity reads local identity metadata outside s.mu when needed and resets stale state
// on account/plan switches, token rotation, or auth file modtime updates.
func (s *Scheduler) syncAuthIdentity(idx, modTime string) (forceFetch bool) {
	modTime = strings.TrimSpace(modTime)

	s.mu.Lock()
	st := s.states[idx]
	idFn := s.identityFn
	modChanged := st != nil && modTime != "" && st.lastModTime != "" && modTime != st.lastModTime
	needUpdateMod := modTime != "" && (st == nil || st.lastModTime != modTime)
	needIdentity := idFn != nil && (st == nil || modChanged ||
		(!st.notOAuth && (st.lastTokenFP == "" || st.authRevoked || !st.rateLimitUntil.IsZero() || !st.backoffUntil.IsZero() || st.pausedReason != "")))
	s.mu.Unlock()

	if !needIdentity && !needUpdateMod {
		return false
	}

	var id AuthIdentity
	if needIdentity {
		id = idFn(idx)
	}

	var logReason string
	s.mu.Lock()
	st = s.states[idx]
	if st == nil {
		if modTime == "" && id == (AuthIdentity{}) {
			s.mu.Unlock()
			return false
		}
		st = s.getOrCreateStateLocked(idx)
	}
	modChanged = modTime != "" && st.lastModTime != "" && modTime != st.lastModTime
	wasNotOAuth := st.notOAuth

	if needIdentity {
		accountOrPlanChanged := (id.AccountID != "" && st.lastAccountID != "" && id.AccountID != st.lastAccountID) ||
			(id.PlanType != "" && st.lastPlanType != "" && !strings.EqualFold(id.PlanType, st.lastPlanType))
		prevFP := firstNonEmpty(st.lastTokenFP, st.revokedTokenFP)
		tokenChanged := id.TokenFP != "" && ((prevFP != "" && id.TokenFP != prevFP) || (st.authRevoked && prevFP == ""))

		switch {
		case accountOrPlanChanged:
			st.notOAuth = false
			st.hasQuota = false
			st.seenFiveHourWindow = false
			st.seenWeeklyWindow = false
			st.hasPrimaryWindow = false
			st.windowActive = false
			st.primaryUsedPercent = 0
			st.primaryResetAt = time.Time{}
			st.hasSecondaryWindow = false
			st.secondaryWindowActive = false
			st.secondaryUsedPct = 0
			st.secondaryResetAt = time.Time{}
			st.allowed = false
			st.limitReached = false
			st.nextAutoWarmupAt = time.Time{}
			st.last5hWarmupAt = time.Time{}
			st.lastWeeklyWarmupAt = time.Time{}
			st.lastCheckedAt = time.Time{}
			st.authRevoked = false
			st.revokedTokenFP = ""
			st.pausedReason = ""
			st.pausedAt = time.Time{}
			st.cycleRetryCount = 0
			st.consecutiveErrors = 0
			st.backoffUntil = time.Time{}
			st.rateLimitUntil = time.Time{}
			st.rateLimitSnap = quotaSnapSig{}
			st.rateLimitObservedExhausted = false
			st.checkError = ""
			st.checkErrorHint = ""
			st.checkErrorDetail = ""
			st.lastAutoWarmupError = ""
			st.lastAutoWarmupErrorCode = ""
			st.lastAutoWarmupErrorHint = ""
			st.lastAutoWarmupErrorDetail = ""
			st.lastTokenFP = id.TokenFP
			st.lastAccountID = id.AccountID
			st.lastPlanType = id.PlanType
			forceFetch = true
			logReason = "identity_changed"

		case tokenChanged:
			st.notOAuth = false
			st.authRevoked = false
			st.revokedTokenFP = ""
			st.pausedReason = ""
			st.pausedAt = time.Time{}
			st.cycleRetryCount = 0
			st.consecutiveErrors = 0
			st.backoffUntil = time.Time{}
			st.rateLimitUntil = time.Time{}
			st.rateLimitSnap = quotaSnapSig{}
			st.rateLimitObservedExhausted = false
			st.checkError = ""
			st.checkErrorHint = ""
			st.checkErrorDetail = ""
			st.lastTokenFP = id.TokenFP
			if id.AccountID != "" {
				st.lastAccountID = id.AccountID
			}
			if id.PlanType != "" {
				st.lastPlanType = id.PlanType
			}
			forceFetch = true
			logReason = "token_changed"

		default:
			if id.TokenFP != "" {
				st.lastTokenFP = id.TokenFP
			}
			if id.AccountID != "" {
				st.lastAccountID = id.AccountID
			}
			if id.PlanType != "" {
				st.lastPlanType = id.PlanType
			}
		}
	}

	if modChanged {
		st.notOAuth = false
		forceFetch = true
		if logReason == "" && wasNotOAuth {
			logReason = "modtime_changed"
		}
	}
	if modTime != "" {
		st.lastModTime = modTime
	}
	s.mu.Unlock()

	if logReason != "" {
		s.logInfo("account_recovered", map[string]any{
			"auth_index": idx,
			"reason":     logReason,
		})
	}
	return forceFetch
}

// RefreshQuotasAsync launches non-blocking, deduplicated, bounded-concurrency quota refreshes
// for enabled Codex OAuth auths whose cache is missing or older than quotaCacheTTL.
// When force is true, quotaCacheTTL and backoffUntil are bypassed (still guarded by refreshing
// dedupe, quotaSem, and minForceRefreshInterval). Returns true if any refresh is in-flight.
func (s *Scheduler) RefreshQuotasAsync(auths []abi.HostAuthFileEntry, force bool) bool {
	if s == nil {
		return false
	}

	s.mu.Lock()
	if s.stopped || s.paused || s.usageFetcher == nil {
		s.mu.Unlock()
		return false
	}
	fetcher := s.usageFetcher
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	baseDelay := time.Duration(s.delaySeconds) * time.Second
	s.mu.Unlock()

	now := s.now()
	var toFetch []string
	anyReenabled := false

	for _, f := range auths {
		if !IsCodexAuth(f) {
			continue
		}
		idx := authIndexOf(f)
		if idx == "" {
			continue
		}
		if f.Disabled {
			s.observeDisabledState(idx, true)
			continue
		}
		reenabled := s.observeDisabledState(idx, false)
		if reenabled {
			anyReenabled = true
			s.logInfo("account_recovered", map[string]any{
				"auth_index": idx,
				"reason":     "reenabled",
			})
		}

		s.mu.Lock()
		stoppedOrPaused := s.stopped || s.paused
		inFlight := s.refreshing[idx]
		s.mu.Unlock()
		if stoppedOrPaused {
			break
		}
		if inFlight {
			continue
		}

		idForce := s.syncAuthIdentity(idx, f.ModTime)

		s.mu.Lock()
		if s.stopped || s.paused {
			s.mu.Unlock()
			break
		}
		if s.refreshing[idx] {
			s.mu.Unlock()
			continue
		}
		st := s.states[idx]
		if st != nil && (st.notOAuth || st.authRevoked) {
			s.mu.Unlock()
			continue
		}
		effectiveForce := force || reenabled || idForce
		if !effectiveForce {
			if st != nil && !st.backoffUntil.IsZero() && now.Before(st.backoffUntil) {
				s.mu.Unlock()
				continue
			}
			if st != nil && !st.lastCheckedAt.IsZero() && now.Sub(st.lastCheckedAt) < quotaCacheTTL {
				s.mu.Unlock()
				continue
			}
		} else if force && !reenabled && !idForce {
			if st != nil && !st.lastCheckedAt.IsZero() && now.Sub(st.lastCheckedAt) < minForceRefreshInterval {
				s.mu.Unlock()
				continue
			}
		}
		s.refreshing[idx] = true
		if s.refreshCount == 0 {
			s.refreshDone = make(chan struct{})
		}
		s.refreshCount++
		s.wg.Add(1)
		toFetch = append(toFetch, idx)
		s.mu.Unlock()
	}

	s.mu.Lock()
	anyRefreshing := len(s.refreshing) > 0
	if anyReenabled && s.enabled && !s.paused && !s.stopped {
		s.signalWakeup()
	}
	s.mu.Unlock()

	for _, idx := range toFetch {
		authIdx := idx
		go func() {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.refreshing, authIdx)
				s.refreshCount--
				if s.refreshCount == 0 && s.refreshDone != nil {
					close(s.refreshDone)
					s.refreshDone = nil
				}
				s.mu.Unlock()
			}()

			s.quotaSem <- struct{}{}
			defer func() { <-s.quotaSem }()

			s.mu.Lock()
			stopped := s.stopped || s.paused
			s.mu.Unlock()
			if stopped {
				return
			}

			snap, err := fetcher(authIdx, usageUA, usageOriginator, timeout)
			s.recordUsageResult(authIdx, snap, err, s.now(), baseDelay, true)
		}()
	}

	return anyRefreshing
}

// RefreshQuotaSync executes a single bounded-concurrency synchronous wham/usage probe
// (used by manual POST /trigger when CPA reports a credential as unavailable).
func (s *Scheduler) RefreshQuotaSync(authIndex string) (*QuotaStatus, error) {
	if s == nil {
		return nil, errors.New("scheduler is not initialized")
	}
	idx := strings.TrimSpace(authIndex)
	if idx == "" {
		return nil, errors.New("auth_index is required")
	}

	s.mu.Lock()
	if s.stopped || s.paused {
		s.mu.Unlock()
		return s.QuotaFor(idx), errors.New("scheduler is stopped or paused")
	}
	fetcher := s.usageFetcher
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	baseDelay := time.Duration(s.delaySeconds) * time.Second
	s.mu.Unlock()

	if fetcher == nil {
		return s.QuotaFor(idx), errors.New("usage fetcher is not initialized")
	}

	s.syncAuthIdentity(idx, "")

	s.mu.Lock()
	if s.stopped || s.paused {
		s.mu.Unlock()
		return s.QuotaFor(idx), errors.New("scheduler is stopped or paused")
	}
	s.mu.Unlock()

	s.quotaSem <- struct{}{}
	defer func() { <-s.quotaSem }()

	s.mu.Lock()
	if s.stopped || s.paused {
		s.mu.Unlock()
		return s.QuotaFor(idx), errors.New("scheduler is stopped or paused")
	}
	s.mu.Unlock()

	snap, err := fetcher(idx, usageUA, usageOriginator, timeout)
	s.recordUsageResult(idx, snap, err, s.now(), baseDelay, false)
	return s.QuotaFor(idx), err
}

// EnsureFreshQuotas synchronously populates cached quota snapshots for enabled Codex OAuth auths.
func (s *Scheduler) EnsureFreshQuotas(auths []abi.HostAuthFileEntry) {
	if s == nil {
		return
	}
	s.mu.Lock()
	fetcher := s.usageFetcher
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	baseDelay := time.Duration(s.delaySeconds) * time.Second
	s.mu.Unlock()
	if fetcher == nil {
		return
	}

	now := s.now()
	var toFetch []string
	for _, f := range auths {
		if !IsCodexAuth(f) {
			continue
		}
		idx := authIndexOf(f)
		if idx == "" {
			continue
		}
		if f.Disabled {
			s.observeDisabledState(idx, true)
			continue
		}
		reenabled := s.observeDisabledState(idx, false)
		idForce := s.syncAuthIdentity(idx, f.ModTime)

		s.mu.Lock()
		st := s.states[idx]
		skip := (st != nil && (st.notOAuth || st.authRevoked)) ||
			(!reenabled && !idForce && st != nil && !st.lastCheckedAt.IsZero() && now.Sub(st.lastCheckedAt) < quotaCacheTTL)
		s.mu.Unlock()
		if !skip {
			toFetch = append(toFetch, idx)
		}
	}

	for _, idx := range toFetch {
		snap, err := fetcher(idx, usageUA, usageOriginator, timeout)
		s.recordUsageResult(idx, snap, err, s.now(), baseDelay, false)
	}
}

// Pause temporarily halts the background loop and drains in-flight async quota refreshes
// (called on plugin.quiesce) without setting stopped, allowing a subsequent Reconfigure to resume.
func (s *Scheduler) Pause() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	wasPaused := s.paused
	s.paused = true
	loopDone, wasRunning := s.detachLoopLocked()
	refreshDone := s.refreshDone
	s.mu.Unlock()

	if loopDone != nil {
		<-loopDone
	}
	if refreshDone != nil {
		<-refreshDone
	}
	if !wasPaused || wasRunning {
		s.logInfo("pause", map[string]any{
			"was_running": wasRunning,
		})
	}
}

// Stop permanently halts all background goroutines (idempotent; called on plugin.shutdown / cliproxyPluginShutdown).
func (s *Scheduler) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	alreadyStopped := s.stopped
	s.stopped = true
	_, wasRunning := s.detachLoopLocked()
	s.mu.Unlock()

	s.wg.Wait()
	if !alreadyStopped {
		s.logInfo("stop", map[string]any{
			"was_running": wasRunning,
		})
	}
}

func (s *Scheduler) detachLoopLocked() (done chan struct{}, wasRunning bool) {
	if s.cancel == nil {
		return s.loopDone, false
	}
	cancel := s.cancel
	s.cancel = nil
	cancel()
	return s.loopDone, true
}

func (s *Scheduler) startLoopLocked() (ctx context.Context, prevDone, done chan struct{}, started bool) {
	if s.cancel != nil || s.stopped || s.paused {
		return nil, nil, nil, false
	}
	select {
	case <-s.wakeup:
	default:
	}
	prevDone = s.loopDone
	done = make(chan struct{})
	ctx, s.cancel = context.WithCancel(context.Background())
	s.loopDone = done
	s.wg.Add(1)
	return ctx, prevDone, done, true
}

func (s *Scheduler) signalWakeup() {
	select {
	case s.wakeup <- struct{}{}:
	default:
	}
}

func (s *Scheduler) runLoop(ctx context.Context, prevDone, done chan struct{}) {
	defer s.wg.Done()
	defer close(done)

	if prevDone != nil {
		<-prevDone
	}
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
	prompt := firstNonEmpty(s.prompt, DefaultPrompt)
	baseDelay := time.Duration(s.delaySeconds) * time.Second
	scanInterval := s.scanInterval
	fetcher := s.usageFetcher
	usageUA := s.cfg.UsageUserAgent
	usageOriginator := s.cfg.UsageOriginator
	timeout := effectiveUsageTimeout(s.cfg.Timeout())
	stagger := s.stagger
	trigStaggerMin := s.triggerStaggerMin
	trigStaggerMax := s.triggerStaggerMax
	s.lastScanAt = now
	s.mu.Unlock()

	if scanInterval <= 0 {
		scanInterval = DefaultAutoWarmupScanMinutes * time.Minute
	}
	nextWake := now.Add(scanInterval)

	if !enabled || s.authClient == nil || fetcher == nil {
		return nextWake
	}

	files, err := s.authClient.ListAuthFiles()
	if err != nil {
		return now.Add(5 * time.Minute)
	}
	s.PruneRemoved(files)

	triggersInPass := 0

	for i, f := range files {
		if ctx.Err() != nil {
			return nextWake
		}
		if !IsCodexAuth(f) {
			continue
		}
		idx := authIndexOf(f)
		if idx == "" {
			continue
		}
		if f.Disabled {
			s.observeDisabledState(idx, true)
			continue
		}

		if i > 0 && stagger > 0 {
			if !sleepCtx(ctx, stagger) {
				return nextWake
			}
		}

		reenabled := s.observeDisabledState(idx, false)
		if reenabled {
			s.logInfo("account_recovered", map[string]any{
				"auth_index": idx,
				"reason":     "reenabled",
			})
		}
		idForce := s.syncAuthIdentity(idx, f.ModTime)
		forceFetch := reenabled || idForce
		pauseExpired := false

		s.mu.Lock()
		st := s.getOrCreateStateLocked(idx)
		if st.notOAuth || st.authRevoked {
			s.mu.Unlock()
			continue
		}
		curNow := s.now()
		if st.pausedReason == pauseReasonTransientFailures && !st.pausedAt.IsZero() && curNow.Sub(st.pausedAt) >= defaultWindowDuration {
			st.pausedReason = ""
			st.pausedAt = time.Time{}
			st.cycleRetryCount = 0
			forceFetch = true
			pauseExpired = true
		}
		// Skip querying if in transient/fetch error backoff (429 rateLimitUntil still probes at scanInterval).
		if !st.backoffUntil.IsZero() && curNow.Before(st.backoffUntil) {
			if st.backoffUntil.Before(nextWake) {
				nextWake = st.backoffUntil
			}
			s.mu.Unlock()
			if pauseExpired {
				s.logInfo("account_recovered", map[string]any{
					"auth_index": idx,
					"reason":     "transient_pause_expired",
				})
			}
			continue
		}
		// Skip re-querying if we already know the next scheduled reset hasn't arrived yet
		// and we checked recently.
		if !forceFetch && st.hasQuota && !st.nextAutoWarmupAt.IsZero() && curNow.Before(st.nextAutoWarmupAt) && curNow.Sub(st.lastCheckedAt) < scanInterval {
			if st.nextAutoWarmupAt.Before(nextWake) {
				nextWake = st.nextAutoWarmupAt
			}
			s.mu.Unlock()
			continue
		}
		s.mu.Unlock()

		if pauseExpired {
			s.logInfo("account_recovered", map[string]any{
				"auth_index": idx,
				"reason":     "transient_pause_expired",
			})
		}

		snap, errFetch := fetcher(idx, usageUA, usageOriginator, timeout)
		checkTime := s.now()
		s.recordUsageResult(idx, snap, errFetch, checkTime, baseDelay, false)

		if errFetch != nil {
			if errors.Is(errFetch, ErrNotOAuth) {
				continue
			}
			var httpErr *UsageHTTPError
			statusCode := 0
			if errors.As(errFetch, &httpErr) {
				statusCode = httpErr.StatusCode
			}
			if IsAuthRevokedError(statusCode, errFetch.Error()) {
				continue
			}
			s.mu.Lock()
			st := s.getOrCreateStateLocked(idx)
			st.consecutiveErrors++
			st.backoffUntil = checkTime.Add(s.transientBackoffLocked(st.consecutiveErrors))
			if st.backoffUntil.Before(nextWake) {
				nextWake = st.backoffUntil
			}
			s.mu.Unlock()
			continue
		}

		fiveHour, weekly := snap.NormalizedWindows()
		active5h := IsWindowActive(fiveHour, checkTime)
		activeWeekly := IsWindowActive(weekly, checkTime)

		postPauseExpired := false
		s.mu.Lock()
		st = s.getOrCreateStateLocked(idx)
		// If normal traffic already activated the window(s), clear any transient cycle pause/retry counter.
		if (active5h || activeWeekly) && (!st.hasPrimaryWindow || active5h) && (!st.hasSecondaryWindow || activeWeekly) {
			st.cycleRetryCount = 0
			if !st.authRevoked {
				st.pausedReason = ""
				st.pausedAt = time.Time{}
			}
		}
		if st.pausedReason == pauseReasonTransientFailures && !st.pausedAt.IsZero() && checkTime.Sub(st.pausedAt) >= defaultWindowDuration {
			st.pausedReason = ""
			st.pausedAt = time.Time{}
			st.cycleRetryCount = 0
			postPauseExpired = true
		}

		has5h := fiveHour != nil || st.seenFiveHourWindow
		hasWeekly := weekly != nil || st.seenWeeklyWindow

		need5h := ((has5h && !active5h) || (!has5h && !hasWeekly)) &&
			(st.last5hWarmupAt.IsZero() || checkTime.Sub(st.last5hWarmupAt) >= autoWarmup5hHardCooldown)
		needWeekly := (hasWeekly && !activeWeekly) &&
			(st.lastWeeklyWarmupAt.IsZero() || checkTime.Sub(st.lastWeeklyWarmupAt) >= autoWarmupWeeklyHardCooldown)

		eligible := snap.EligibleForWarmup(f)
		inBackoff := !st.backoffUntil.IsZero() && checkTime.Before(st.backoffUntil)
		inRateLimit := !st.rateLimitUntil.IsZero() && checkTime.Before(st.rateLimitUntil)
		cyclePaused := st.pausedReason != ""
		scheduledNext := st.nextAutoWarmupAt
		accountJitter := st.jitterOffset
		if inBackoff && st.backoffUntil.Before(nextWake) {
			nextWake = st.backoffUntil
		}
		if inRateLimit && st.rateLimitUntil.Before(nextWake) {
			nextWake = st.rateLimitUntil
		}
		if st.pausedReason == pauseReasonTransientFailures && !st.pausedAt.IsZero() {
			if expireAt := st.pausedAt.Add(defaultWindowDuration); expireAt.After(checkTime) && expireAt.Before(nextWake) {
				nextWake = expireAt
			}
		}
		s.mu.Unlock()

		if postPauseExpired {
			s.logInfo("account_recovered", map[string]any{
				"auth_index": idx,
				"reason":     "transient_pause_expired",
			})
		}

		if !eligible || (!need5h && !needWeekly) || inBackoff || inRateLimit || cyclePaused {
			if !scheduledNext.IsZero() && scheduledNext.After(checkTime) && scheduledNext.Before(nextWake) {
				nextWake = scheduledNext
			}
			// If CPA still has a future cooldown retry timestamp, wake right after it expires
			// instead of sleeping for the entire scanInterval (e.g. 60m).
			if IsEffectivelyUnavailable(f, checkTime) {
				if retryAt, ok := ParseNextRetryAfter(f); ok && retryAt.After(checkTime) {
					wakeAt := retryAt.Add(baseDelay + accountJitter)
					if wakeAt.Before(nextWake) {
						nextWake = wakeAt
					}
					s.mu.Lock()
					curSt := s.getOrCreateStateLocked(idx)
					exhaustedWeekly := curSt.hasSecondaryWindow && curSt.secondaryUsedPct >= 100
					if !exhaustedWeekly && !inRateLimit && (curSt.nextAutoWarmupAt.IsZero() || wakeAt.Before(curSt.nextAutoWarmupAt)) {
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

		// Space multiple account triggers within the same pass by 20-60s random stagger.
		if triggersInPass > 0 && trigStaggerMax > 0 {
			waitStagger := s.randDuration(trigStaggerMin, trigStaggerMax)
			if !sleepCtx(ctx, waitStagger) {
				return nextWake
			}
		}

		// Clear CPA's stale in-memory cooldown state before triggering if raw f.Unavailable is true.
		if f.Unavailable && s.authClient != nil {
			_ = s.authClient.ResetCooldown(idx)
		}

		// Trigger through the exact same Handler.Trigger pipeline.
		resp := s.triggerFn(idx, model, effort, prompt)
		triggersInPass++
		afterTrigger := s.now()

		if resp.OK {
			s.RecordOptimisticWarmupSuccess(idx, afterTrigger)
			s.mu.Lock()
			st = s.getOrCreateStateLocked(idx)
			st.lastAutoWarmupAt = afterTrigger
			st.lastAutoWarmupOK = true
			st.lastAutoWarmupError = ""
			st.lastAutoWarmupErrorCode = ""
			st.lastAutoWarmupErrorHint = ""
			st.lastAutoWarmupErrorDetail = ""
			if need5h {
				st.last5hWarmupAt = afterTrigger
			}
			if needWeekly {
				st.lastWeeklyWarmupAt = afterTrigger
			}
			if !st.nextAutoWarmupAt.IsZero() && st.nextAutoWarmupAt.Before(nextWake) {
				nextWake = st.nextAutoWarmupAt
			}
			s.mu.Unlock()
			continue
		}

		// Classified failure handling (do NOT write hard cooldowns on failure).
		s.mu.Lock()
		st = s.getOrCreateStateLocked(idx)
		st.lastAutoWarmupAt = afterTrigger
		st.lastAutoWarmupOK = false
		st.lastAutoWarmupError = resp.Error
		st.lastAutoWarmupErrorCode = resp.ErrorCode
		st.lastAutoWarmupErrorHint = resp.ErrorHint
		st.lastAutoWarmupErrorDetail = truncateRunes(firstNonEmpty(resp.ErrorDetail, resp.Error), maxDetailRunes)
		s.mu.Unlock()

		switch {
		case isTriggerAuthRevoked(resp):
			s.RecordAuthRevoked(idx, firstNonEmpty(resp.ErrorDetail, resp.Error))

		case isTriggerRateLimit(resp):
			if resumeAt := s.RecordRateLimit(idx, firstNonEmpty(resp.ErrorDetail, resp.Error), f.NextRetryAfter); !resumeAt.IsZero() && resumeAt.Before(nextWake) {
				nextWake = resumeAt
			}

		default:
			// Transient error (timeout / 5xx / network): bounded 3-failure retry with jittered backoff.
			s.mu.Lock()
			st = s.getOrCreateStateLocked(idx)
			st.consecutiveErrors++
			st.cycleRetryCount++
			if st.cycleRetryCount >= maxTransientCycleFailures {
				st.pausedReason = pauseReasonTransientFailures
				st.pausedAt = afterTrigger
				st.backoffUntil = afterTrigger.Add(30 * time.Minute)
			} else {
				st.backoffUntil = afterTrigger.Add(s.transientBackoffLocked(st.cycleRetryCount))
				if st.backoffUntil.Before(nextWake) {
					nextWake = st.backoffUntil
				}
			}
			s.mu.Unlock()
		}
	}

	return nextWake
}

func (s *Scheduler) recordUsageResult(authIndex string, snap *WhamUsageSnapshot, err error, now time.Time, baseDelay time.Duration, fromAsync bool) {
	if err != nil {
		if errors.Is(err, ErrNotOAuth) {
			s.mu.Lock()
			st := s.getOrCreateStateLocked(authIndex)
			st.lastCheckedAt = now
			st.notOAuth = true
			st.checkError = ""
			st.checkErrorHint = ""
			st.checkErrorDetail = ""
			s.mu.Unlock()
			return
		}
		summary, hint, detail := classifyUsageError(err)
		var httpErr *UsageHTTPError
		statusCode := 0
		if errors.As(err, &httpErr) {
			statusCode = httpErr.StatusCode
		}
		revoked := IsAuthRevokedError(statusCode, err.Error())
		var id AuthIdentity
		if revoked {
			id = s.readIdentity(authIndex)
		}

		s.mu.Lock()
		st := s.getOrCreateStateLocked(authIndex)
		st.lastCheckedAt = now
		if revoked {
			st.authRevoked = true
			st.revokedTokenFP = firstNonEmpty(id.TokenFP, st.lastTokenFP)
			if id.TokenFP != "" {
				st.lastTokenFP = id.TokenFP
			}
			if id.AccountID != "" {
				st.lastAccountID = id.AccountID
			}
			if id.PlanType != "" {
				st.lastPlanType = id.PlanType
			}
			st.pausedReason = pauseReasonTokenRevoked
			if st.pausedAt.IsZero() {
				st.pausedAt = now
			}
			st.nextAutoWarmupAt = time.Time{}
		}
		st.checkError = summary
		st.checkErrorHint = hint
		st.checkErrorDetail = detail
		s.mu.Unlock()
		return
	}

	fiveHour, weekly := snap.NormalizedWindows()
	snapEligible := isSnapshotEligible(snap)

	var recoveredReason string
	s.mu.Lock()
	st := s.getOrCreateStateLocked(authIndex)
	st.lastCheckedAt = now
	st.notOAuth = false
	st.hasQuota = true
	st.checkError = ""
	st.checkErrorHint = ""
	st.checkErrorDetail = ""
	st.allowed = snap.Allowed
	st.limitReached = snap.LimitReached
	st.authRevoked = false
	st.revokedTokenFP = ""
	if st.pausedReason == pauseReasonTokenRevoked {
		st.pausedReason = ""
		st.pausedAt = time.Time{}
	}

	hadBackoff := !st.backoffUntil.IsZero() && now.Before(st.backoffUntil)
	st.consecutiveErrors = 0
	st.backoffUntil = time.Time{}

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

	shouldWake := false
	curSig := snapshotSigFromState(st)
	if !st.rateLimitUntil.IsZero() {
		switch {
		case !now.Before(st.rateLimitUntil):
			st.rateLimitUntil = time.Time{}
			st.rateLimitSnap = quotaSnapSig{}
			st.rateLimitObservedExhausted = false
		case !snapEligible:
			st.rateLimitObservedExhausted = true
		case st.rateLimitObservedExhausted || snapshotShowsRecovery(st.rateLimitSnap, curSig):
			st.rateLimitUntil = time.Time{}
			st.rateLimitSnap = quotaSnapSig{}
			st.rateLimitObservedExhausted = false
			recoveredReason = "rate_limit_recovered"
			if fromAsync && s.enabled && !s.paused && !s.stopped && st.pausedReason == "" {
				shouldWake = true
			}
		case !st.rateLimitSnap.hasQuota:
			st.rateLimitSnap = curSig
		}
	}
	if hadBackoff {
		if recoveredReason == "" {
			recoveredReason = "backoff_cleared"
		}
		if fromAsync && s.enabled && !s.paused && !s.stopped && st.pausedReason == "" {
			shouldWake = true
		}
	}

	s.ensureJitterLocked(st)
	st.nextAutoWarmupAt = computeNextFromState(st, baseDelay+st.jitterOffset)
	if !st.rateLimitUntil.IsZero() && (st.nextAutoWarmupAt.IsZero() || st.nextAutoWarmupAt.Before(st.rateLimitUntil)) {
		st.nextAutoWarmupAt = st.rateLimitUntil
	}
	if shouldWake {
		s.signalWakeup()
	}
	s.mu.Unlock()

	if recoveredReason != "" {
		s.logInfo("account_recovered", map[string]any{
			"auth_index": authIndex,
			"reason":     recoveredReason,
		})
	}
}

func isSnapshotEligible(snap *WhamUsageSnapshot) bool {
	if snap == nil || !snap.Allowed || snap.LimitReached {
		return false
	}
	fiveHour, weekly := snap.NormalizedWindows()
	if fiveHour != nil && fiveHour.UsedPercent >= 100 {
		return false
	}
	if weekly != nil && weekly.UsedPercent >= 100 {
		return false
	}
	return true
}

func snapshotSigFromState(st *accountScheduleState) quotaSnapSig {
	if st == nil || !st.hasQuota {
		return quotaSnapSig{}
	}
	sig := quotaSnapSig{
		hasQuota:      true,
		allowed:       st.allowed,
		limitReached:  st.limitReached,
		primaryUsed:   st.primaryUsedPercent,
		secondaryUsed: st.secondaryUsedPct,
	}
	if !st.primaryResetAt.IsZero() {
		sig.primaryResetUnix = st.primaryResetAt.Unix()
	}
	if !st.secondaryResetAt.IsZero() {
		sig.secondaryResetUnix = st.secondaryResetAt.Unix()
	}
	return sig
}

func snapshotShowsRecovery(prev, cur quotaSnapSig) bool {
	if !prev.hasQuota {
		return false
	}
	if prev.primaryResetUnix != cur.primaryResetUnix || prev.secondaryResetUnix != cur.secondaryResetUnix {
		return true
	}
	if cur.primaryUsed < prev.primaryUsed || cur.secondaryUsed < prev.secondaryUsed {
		return true
	}
	if (prev.limitReached && !cur.limitReached) || (!prev.allowed && cur.allowed) {
		return true
	}
	return false
}

func (s *Scheduler) ensureJitterLocked(st *accountScheduleState) {
	if !st.jitterRolled {
		st.jitterOffset = s.rollJitterLocked()
		st.jitterRolled = true
	}
}

func (s *Scheduler) rollJitterLocked() time.Duration {
	if s.jitterSeconds <= 0 {
		return 0
	}
	return s.randDuration(0, time.Duration(s.jitterSeconds)*time.Second)
}

func (s *Scheduler) randDuration(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	if s.randDur != nil {
		return s.randDur(min, max)
	}
	return cryptoRandDuration(min, max)
}

func (s *Scheduler) transientBackoffLocked(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return s.randDuration(3*time.Minute, 5*time.Minute)
	case attempt == 2:
		return s.randDuration(10*time.Minute, 15*time.Minute)
	default:
		return 30 * time.Minute
	}
}

func cryptoRandDuration(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	diff := int64(max - min)
	n, err := rand.Int(rand.Reader, big.NewInt(diff+1))
	if err != nil {
		return min
	}
	return min + time.Duration(n.Int64())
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
