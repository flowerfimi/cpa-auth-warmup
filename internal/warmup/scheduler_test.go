package warmup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cpa-auth-warmup/internal/abi"
)

type stubUsageClient struct {
	authFiles map[string]abi.HostAuthGetResponse
	httpResp  abi.HostHTTPDoResponse
	httpErr   error
	lastReq   abi.HostHTTPDoRequest
}

func (s *stubUsageClient) GetAuthFile(authIndex string) (abi.HostAuthGetResponse, error) {
	resp, ok := s.authFiles[authIndex]
	if !ok {
		return abi.HostAuthGetResponse{}, errors.New("not found")
	}
	return resp, nil
}

func (s *stubUsageClient) DoHostHTTP(req abi.HostHTTPDoRequest) (abi.HostHTTPDoResponse, error) {
	s.lastReq = req
	return s.httpResp, s.httpErr
}

func makeFakeJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	rawClaims, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(rawClaims)
	return hdr + "." + payload + ".sig"
}

func TestFetchCodexUsageAndJWTAccountID(t *testing.T) {
	jwt := makeFakeJWT(map[string]any{
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-from-jwt",
		},
	})
	authJSON, _ := json.Marshal(map[string]any{
		"type":         "codex",
		"access_token": "tok-123",
		"id_token":     jwt,
	})
	apiKeyJSON, _ := json.Marshal(map[string]any{
		"type":    "codex",
		"api_key": "sk-only",
	})

	usageBody := []byte(`{
		"rate_limit": {
			"allowed": true,
			"limit_reached": false,
			"primary_window": {
				"used_percent": 0,
				"limit_window_seconds": 18000,
				"reset_after_seconds": 16000,
				"reset_at": 1800000000
			},
			"secondary_window": {
				"used_percent": 42,
				"limit_window_seconds": 604800,
				"reset_after_seconds": 300000,
				"reset_at": 1800300000
			}
		}
	}`)

	client := &stubUsageClient{
		authFiles: map[string]abi.HostAuthGetResponse{
			"oauth-1":  {AuthIndex: "oauth-1", JSON: authJSON},
			"apikey-1": {AuthIndex: "apikey-1", JSON: apiKeyJSON},
		},
		httpResp: abi.HostHTTPDoResponse{
			StatusCode: http.StatusOK,
			Body:       usageBody,
		},
	}

	snap, err := FetchCodexUsage(client, "oauth-1", "", "", 10*time.Second)
	if err != nil {
		t.Fatalf("FetchCodexUsage failed: %v", err)
	}
	if !snap.Allowed || snap.LimitReached || snap.PrimaryWindow == nil || snap.SecondaryWindow == nil {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.SecondaryWindow.UsedPercent != 42 || snap.SecondaryWindow.ResetAt != 1800300000 {
		t.Fatalf("unexpected secondary window: %+v", snap.SecondaryWindow)
	}
	if got := client.lastReq.Headers["Chatgpt-Account-Id"]; len(got) != 1 || got[0] != "acct-from-jwt" {
		t.Fatalf("expected Chatgpt-Account-Id from JWT, got %v", got)
	}
	if got := client.lastReq.Headers["User-Agent"]; len(got) != 1 || got[0] != DefaultUsageUserAgent {
		t.Fatalf("expected outbound User-Agent=%q, got %v", DefaultUsageUserAgent, got)
	}
	if got := client.lastReq.Headers["Originator"]; len(got) != 1 || got[0] != DefaultUsageOriginator {
		t.Fatalf("expected outbound Originator=%q, got %v", DefaultUsageOriginator, got)
	}
	if got := client.lastReq.Headers["Accept"]; len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("expected Accept=application/json, got %v", got)
	}

	// Non-OAuth entry without access_token must return ErrNotOAuth.
	if _, err := FetchCodexUsage(client, "apikey-1", "", "", 10*time.Second); !errors.Is(err, ErrNotOAuth) {
		t.Fatalf("expected ErrNotOAuth, got %v", err)
	}

	// socks5h:// must normalize cleanly to socks5:// for Go stdlib http.ProxyURL.
	parsedProxy, err := normalizeProxyURL("socks5h://user:pass@127.0.0.1:1080")
	if err != nil {
		t.Fatalf("normalizeProxyURL failed: %v", err)
	}
	if parsedProxy.Scheme != "socks5" || parsedProxy.Host != "127.0.0.1:1080" {
		t.Fatalf("unexpected normalized proxy URL: %s", parsedProxy.String())
	}
}

func TestSchedulerActiveWindowZeroPercentDoesNotTrigger(t *testing.T) {
	now := time.Date(2026, 12, 15, 23, 0, 0, 0, time.UTC)
	resetAt := now.Add(16000 * time.Second)
	weeklyResetAt := now.Add(72 * time.Hour)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true
	cfg.AutoWarmupDelaySeconds = 15
	cfg.AutoWarmupJitterSeconds = 0

	authClient := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "codex-1", Name: "c1.json", Provider: "codex"},
		},
	}

	var triggerCount int32
	s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		atomic.AddInt32(&triggerCount, 1)
		return TriggerResponse{OK: true, StatusCode: 200}
	})
	s.now = func() time.Time { return now }
	s.stagger = 0
	s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{
			Allowed:      true,
			LimitReached: false,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        0, // stays 0 even when active!
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  16000,
				ResetAt:            resetAt.Unix(),
			},
			SecondaryWindow: &WhamWindow{
				UsedPercent:        35,
				LimitWindowSeconds: 604800,
				ResetAfterSeconds:  259200,
				ResetAt:            weeklyResetAt.Unix(),
			},
		}, nil
	}

	s.RunOnce(context.Background())

	if atomic.LoadInt32(&triggerCount) != 0 {
		t.Fatalf("active 5h window with used_percent=0 must NOT trigger, got %d triggers", triggerCount)
	}

	q := s.QuotaFor("codex-1")
	if q == nil {
		t.Fatal("expected QuotaStatus to be populated")
	}
	if !q.WindowActive {
		t.Fatal("expected WindowActive=true")
	}
	if q.PrimaryResetAt != resetAt.Format(time.RFC3339) {
		t.Fatalf("expected PrimaryResetAt=%s, got %s", resetAt.Format(time.RFC3339), q.PrimaryResetAt)
	}
	if q.SecondaryResetAt != weeklyResetAt.Format(time.RFC3339) {
		t.Fatalf("expected SecondaryResetAt=%s, got %s", weeklyResetAt.Format(time.RFC3339), q.SecondaryResetAt)
	}
	expectedNext := resetAt.Add(15 * time.Second).Format(time.RFC3339)
	if q.NextAutoWarmupAt != expectedNext {
		t.Fatalf("expected NextAutoWarmupAt=%s, got %s", expectedNext, q.NextAutoWarmupAt)
	}
}

func TestSchedulerIdleWindowTriggersOnceAndRespectsCooldown(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true
	cfg.AutoWarmupDelaySeconds = 15
	cfg.AutoWarmupJitterSeconds = 0

	authClient := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "codex-idle-nil", Name: "c1.json", Provider: "codex"},
			{AuthIndex: "codex-idle-full", Name: "c2.json", Provider: "codex"},
		},
	}

	triggered := map[string]int{}
	var seenPrompts []string
	s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		triggered[authIndex]++
		seenPrompts = append(seenPrompts, prompt)
		return TriggerResponse{OK: true, StatusCode: 200, Model: model, AuthIndex: authIndex}
	})
	s.now = func() time.Time { return now }
	s.stagger = 0
	s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		if authIndex == "codex-idle-nil" {
			return &WhamUsageSnapshot{
				Allowed:       true,
				PrimaryWindow: nil,
			}, nil
		}
		return &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        0,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  17995, // >= limit - 10 => idle/just-reset
				ResetAt:            now.Add(17995 * time.Second).Unix(),
			},
		}, nil
	}

	// First pass triggers each idle account once.
	s.RunOnce(context.Background())
	if triggered["codex-idle-nil"] != 1 || triggered["codex-idle-full"] != 1 {
		t.Fatalf("expected 1 trigger each, got %+v", triggered)
	}
	for _, p := range seenPrompts {
		if p != DefaultPrompt {
			t.Fatalf("expected default prompt %q, got %q", DefaultPrompt, p)
		}
	}

	// Second pass 30 minutes later must NOT re-trigger due to 4h30m hard cooldown.
	now = now.Add(30 * time.Minute)
	s.RunOnce(context.Background())
	if triggered["codex-idle-nil"] != 1 || triggered["codex-idle-full"] != 1 {
		t.Fatalf("hard cooldown violated, got %+v", triggered)
	}

	q := s.QuotaFor("codex-idle-nil")
	if q == nil || !q.LastAutoWarmupOK || q.LastAutoWarmupAt == "" {
		t.Fatalf("expected recorded last_auto_warmup_ok=true, got %+v", q)
	}
}

func TestSchedulerSafetyGuardsSkipIneligible(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true

	authClient := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "weekly-full", Provider: "codex"},
			{AuthIndex: "not-allowed", Provider: "codex"},
			{AuthIndex: "limit-reached", Provider: "codex"},
			{AuthIndex: "disabled-one", Provider: "codex", Disabled: true},
			{AuthIndex: "unavail-one", Provider: "codex", Unavailable: true},
			{AuthIndex: "unknown-plugin", Provider: "unknown"},
		},
	}

	var triggers int32
	s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		atomic.AddInt32(&triggers, 1)
		return TriggerResponse{OK: true, StatusCode: 200}
	})
	s.now = func() time.Time { return now }
	s.stagger = 0
	s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		switch authIndex {
		case "weekly-full":
			return &WhamUsageSnapshot{
				Allowed:         true,
				SecondaryWindow: &WhamWindow{UsedPercent: 100},
			}, nil
		case "not-allowed":
			return &WhamUsageSnapshot{Allowed: false}, nil
		case "limit-reached", "unavail-one":
			return &WhamUsageSnapshot{Allowed: true, LimitReached: true}, nil
		default:
			return &WhamUsageSnapshot{Allowed: true}, nil
		}
	}

	s.RunOnce(context.Background())

	if atomic.LoadInt32(&triggers) != 0 {
		t.Fatalf("ineligible accounts must never trigger, got %d", triggers)
	}
}

func TestSchedulerErrorBackoffPreventsSpam(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true

	authClient := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "codex-err", Provider: "codex"},
		},
	}

	var triggers int32
	s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		atomic.AddInt32(&triggers, 1)
		return TriggerResponse{OK: false, StatusCode: 500, Error: "upstream timeout"}
	})
	s.now = func() time.Time { return now }
	s.randDur = func(min, max time.Duration) time.Duration { return max } // deterministic 5m, 15m, 30m
	s.stagger = 0
	s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
	}

	// Attempt 1 fails -> enters 5m backoff.
	s.RunOnce(context.Background())
	if atomic.LoadInt32(&triggers) != 1 {
		t.Fatalf("expected 1 trigger on initial attempt, got %d", triggers)
	}

	// 2 minutes later -> still in 5m backoff, must not retry.
	now = now.Add(2 * time.Minute)
	s.RunOnce(context.Background())
	if atomic.LoadInt32(&triggers) != 1 {
		t.Fatalf("expected backoff to prevent retry at +2m, got %d", triggers)
	}

	// 6 minutes later -> 5m backoff expired -> 2nd attempt fails -> enters 15m backoff.
	now = now.Add(4 * time.Minute)
	s.RunOnce(context.Background())
	if atomic.LoadInt32(&triggers) != 2 {
		t.Fatalf("expected 2nd attempt after 5m backoff, got %d", triggers)
	}

	// 10 minutes later -> still in 15m backoff, must not retry.
	now = now.Add(10 * time.Minute)
	s.RunOnce(context.Background())
	if atomic.LoadInt32(&triggers) != 2 {
		t.Fatalf("expected 15m backoff to block retry, got %d", triggers)
	}
}

func TestSchedulerToggleAndCleanStop(t *testing.T) {
	cfg := DefaultConfig()
	authClient := stubHostAuthClient{files: []abi.HostAuthFileEntry{}}
	h := NewHandler(cfg, NewNonceStore(), authClient)
	s := NewScheduler(cfg, authClient, nil, h.Trigger)
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true}, nil
	}
	h.SetScheduler(s)

	// Enable via POST /auto-warmup with custom prompt.
	respOn := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auto-warmup",
		Body:   []byte(`{"enabled":true,"model":"gpt-5.4","reasoning_effort":"medium","prompt":"ping!","scan_now":true}`),
	})
	if respOn.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", respOn.StatusCode, string(respOn.Body))
	}
	var outOn AutoWarmupResponse
	if err := json.Unmarshal(respOn.Body, &outOn); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !outOn.OK || !outOn.AutoWarmup.Enabled || outOn.AutoWarmup.Model != "gpt-5.4" || outOn.AutoWarmup.ReasoningEffort != "medium" || outOn.AutoWarmup.Prompt != "ping!" {
		t.Fatalf("unexpected enable response: %+v", outOn)
	}

	// Disable via POST /auto-warmup.
	respOff := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auto-warmup",
		Body:   []byte(`{"enabled":false}`),
	})
	var outOff AutoWarmupResponse
	if err := json.Unmarshal(respOff.Body, &outOff); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !outOff.OK || outOff.AutoWarmup.Enabled {
		t.Fatalf("unexpected disable response: %+v", outOff)
	}

	// Stop is idempotent and exits cleanly.
	s.Stop()
	s.Stop()
}

func TestHandlerAuthsPopulatesQuotaEvenWhenAutoWarmupDisabled(t *testing.T) {
	now := time.Date(2026, 12, 15, 23, 0, 0, 0, time.UTC)
	resetAt := now.Add(4 * time.Hour)
	weeklyResetAt := now.Add(96 * time.Hour)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = false

	authClient := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "codex-1", Name: "c1.json", Provider: "codex"},
			{AuthIndex: "unknown-1", Name: "plugin-data/mistral-bridge/state.json", Provider: "unknown"},
		},
	}

	var triggers int32
	h := NewHandler(cfg, NewNonceStore(), authClient)
	s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		atomic.AddInt32(&triggers, 1)
		return TriggerResponse{OK: true, StatusCode: 200}
	})
	s.now = func() time.Time { return now }
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        5,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  14400,
				ResetAt:            resetAt.Unix(),
			},
			SecondaryWindow: &WhamWindow{
				UsedPercent:        53,
				LimitWindowSeconds: 604800,
				ResetAfterSeconds:  345600,
				ResetAt:            weeklyResetAt.Unix(),
			},
		}, nil
	}
	h.SetScheduler(s)
	defer s.Stop()

	// Synchronous seed or wait for async refresh to complete.
	var parsed AuthsResponse
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodGet,
			Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if !parsed.QuotaRefreshing || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if parsed.QuotaRefreshing {
		t.Fatal("expected quota_refreshing to clear after async fetch completes")
	}
	if len(parsed.Auths) != 1 || parsed.Auths[0].AuthIndex != "codex-1" {
		t.Fatalf("expected only codex-1 in auths, got %+v", parsed.Auths)
	}
	if parsed.AutoWarmup == nil || parsed.AutoWarmup.Enabled || parsed.AutoWarmup.DelaySeconds != DefaultAutoWarmupDelaySeconds || parsed.AutoWarmup.ScanMinutes != DefaultAutoWarmupScanMinutes {
		t.Fatalf("expected auto_warmup defaults (enabled=false, delay=60, scan=60), got %+v", parsed.AutoWarmup)
	}
	q := parsed.Auths[0].Quota
	if q == nil || !q.WindowActive || q.PrimaryResetAt != resetAt.Format(time.RFC3339) || q.SecondaryResetAt != weeklyResetAt.Format(time.RFC3339) || q.SecondaryUsedPercent != 53 {
		t.Fatalf("expected populated 5h & weekly quota, got %+v", q)
	}
	if atomic.LoadInt32(&triggers) != 0 {
		t.Fatalf("GET /auths must never trigger warmup, got %d", triggers)
	}
}

func TestAutoWarmupRuntimeTimingUpdateAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	resetAt := now.Add(3 * time.Hour)

	cfg := DefaultConfig()
	authClient := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "codex-1", Name: "c1.json", Provider: "codex"},
		},
	}
	h := NewHandler(cfg, NewNonceStore(), authClient)
	s := NewScheduler(cfg, authClient, nil, h.Trigger)
	s.now = func() time.Time { return now }
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        0,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  10800,
				ResetAt:            resetAt.Unix(),
			},
		}, nil
	}
	h.SetScheduler(s)
	defer s.Stop()

	// Seed cached quota synchronously.
	s.EnsureFreshQuotas(authClient.files)

	// Update delay_seconds=30, jitter_seconds=0, scan_minutes=10 and enable auto-warmup.
	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auto-warmup",
		Body:   []byte(`{"enabled":true,"delay_seconds":30,"jitter_seconds":0,"scan_minutes":10}`),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(resp.Body))
	}
	var out AutoWarmupResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !out.OK || out.AutoWarmup.DelaySeconds != 30 || out.AutoWarmup.JitterSeconds != 0 || out.AutoWarmup.ScanMinutes != 10 {
		t.Fatalf("expected delay_seconds=30 jitter_seconds=0 scan_minutes=10, got %+v", out.AutoWarmup)
	}

	// Cached account's NextAutoWarmupAt must immediately shift to resetAt + 30s.
	q := s.QuotaFor("codex-1")
	expectedNext := resetAt.Add(30 * time.Second).Format(time.RFC3339)
	if q == nil || q.NextAutoWarmupAt != expectedNext {
		t.Fatalf("expected NextAutoWarmupAt=%s, got %+v", expectedNext, q)
	}

	// Out-of-range delay_seconds, jitter_seconds, and scan_minutes must return HTTP 400.
	for _, badBody := range []string{
		`{"delay_seconds":2}`,
		`{"delay_seconds":3601}`,
		`{"jitter_seconds":-1}`,
		`{"jitter_seconds":3601}`,
		`{"scan_minutes":1}`,
		`{"scan_minutes":1441}`,
	} {
		badResp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/auto-warmup",
			Body:   []byte(badBody),
		})
		if badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("payload %s expected 400, got %d: %s", badBody, badResp.StatusCode, string(badResp.Body))
		}
	}
}

func TestSchedulerWeeklyOnlyAndDualWindowCases(t *testing.T) {
	t.Run("weekly-only account classifies into SecondaryWindow and triggers on weekly reset", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
		weeklyReset := now.Add(48 * time.Hour)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "weekly-only", Provider: "codex"}},
		}

		var triggers int32
		weeklyActive := true
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			// OpenAI puts the 7d window in primary_window with secondary_window == nil.
			if weeklyActive {
				return &WhamUsageSnapshot{
					Allowed: true,
					PrimaryWindow: &WhamWindow{
						UsedPercent:        20,
						LimitWindowSeconds: 604800,
						ResetAfterSeconds:  172800,
						ResetAt:            weeklyReset.Unix(),
					},
				}, nil
			}
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 604800,
					ResetAfterSeconds:  604798, // idle/just-reset
					ResetAt:            now.Add(604798 * time.Second).Unix(),
				},
			}, nil
		}

		// While weekly window is active: does not trigger, schedules weeklyReset + 60s, has_primary_window=false.
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 0 {
			t.Fatalf("expected 0 triggers while weekly active, got %d", triggers)
		}
		q := s.QuotaFor("weekly-only")
		if q == nil || q.HasPrimaryWindow || !q.HasSecondaryWindow || !q.SecondaryWindowActive {
			t.Fatalf("expected weekly-only flags (has_primary=false, has_secondary=true, secondary_active=true), got %+v", q)
		}
		expectedNext := weeklyReset.Add(60 * time.Second).Format(time.RFC3339)
		if q.NextAutoWarmupAt != expectedNext {
			t.Fatalf("expected NextAutoWarmupAt=%s, got %s", expectedNext, q.NextAutoWarmupAt)
		}

		// After weekly window resets: triggers once!
		now = weeklyReset.Add(61 * time.Second)
		weeklyActive = false
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 1 {
			t.Fatalf("expected 1 trigger after weekly reset, got %d", triggers)
		}
	})

	t.Run("dual-window weekly reset while 5h active <100% triggers immediately even after recent 5h warmup", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
		fiveHourReset := now.Add(3 * time.Hour)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "dual-1", Provider: "codex"}},
		}

		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
		// Simulate 5h warmup happened 2h ago (within 4h30m 5h cooldown, but weekly cooldown is independent!).
		s.states["dual-1"] = &accountScheduleState{
			seenFiveHourWindow: true,
			seenWeeklyWindow:   true,
			last5hWarmupAt:     now.Add(-2 * time.Hour),
		}
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        15,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  10800,
					ResetAt:            fiveHourReset.Unix(),
				},
				SecondaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 604800,
					ResetAfterSeconds:  604795, // weekly just reset!
					ResetAt:            now.Add(604795 * time.Second).Unix(),
				},
			}, nil
		}

		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 1 {
			t.Fatalf("expected immediate trigger on weekly reset while 5h active <100%%, got %d", triggers)
		}

		// Subsequent scan 10m later must NOT re-trigger due to 24h weekly cooldown.
		now = now.Add(10 * time.Minute)
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 1 {
			t.Fatalf("expected 24h weekly cooldown to block duplicate trigger, got %d", triggers)
		}
	})

	t.Run("dual-window weekly reset while 5h at 100% waits for 5h reset", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
		fiveHourReset := now.Add(2 * time.Hour)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "dual-5h-full", Provider: "codex"}},
		}

		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        100, // 5h exhausted!
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  7200,
					ResetAt:            fiveHourReset.Unix(),
				},
				SecondaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 604800,
					ResetAfterSeconds:  604795, // weekly already reset!
					ResetAt:            now.Add(604795 * time.Second).Unix(),
				},
			}, nil
		}

		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 0 {
			t.Fatalf("must NOT trigger while 5h is 100%%, got %d", triggers)
		}
		q := s.QuotaFor("dual-5h-full")
		expectedNext := fiveHourReset.Add(60 * time.Second).Format(time.RFC3339)
		if q == nil || q.NextAutoWarmupAt != expectedNext {
			t.Fatalf("expected NextAutoWarmupAt=%s (waiting for 5h reset), got %+v", expectedNext, q)
		}
	})

	t.Run("dual-window 5h reset while weekly at 100% skips and schedules weekly reset", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
		weeklyReset := now.Add(36 * time.Hour)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "dual-weekly-full", Provider: "codex"}},
		}

		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  17995, // 5h reset!
					ResetAt:            now.Add(17995 * time.Second).Unix(),
				},
				SecondaryWindow: &WhamWindow{
					UsedPercent:        100, // weekly exhausted!
					LimitWindowSeconds: 604800,
					ResetAfterSeconds:  129600,
					ResetAt:            weeklyReset.Unix(),
				},
			}, nil
		}

		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 0 {
			t.Fatalf("must NOT trigger while weekly is 100%%, got %d", triggers)
		}
		q := s.QuotaFor("dual-weekly-full")
		expectedNext := weeklyReset.Add(60 * time.Second).Format(time.RFC3339)
		if q == nil || q.NextAutoWarmupAt != expectedNext {
			t.Fatalf("expected NextAutoWarmupAt=%s (waiting for weekly reset), got %+v", expectedNext, q)
		}
	})
}

func TestStaleCooldownNormalizationResetAndAsyncRefresh(t *testing.T) {
	t.Run("stale expired cooldown normalizes in GET /auths and resets cooldown on RunOnce", func(t *testing.T) {
		now := time.Now()
		expiredRetry := now.Add(-1 * time.Hour).Format(time.RFC3339)

		var resetCalls int32
		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{
				{
					AuthIndex:      "stale-1",
					Name:           "c1.json",
					Provider:       "codex",
					Status:         "error",
					Unavailable:    true,
					NextRetryAfter: expiredRetry,
				},
			},
			resetFn: func(authIndex string) error {
				if authIndex == "stale-1" {
					atomic.AddInt32(&resetCalls, 1)
				}
				return nil
			},
		}

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		h := NewHandler(cfg, NewNonceStore(), authClient)

		// GET /auths normalizes expired cooldown to unavailable=false, status="active".
		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodGet,
			Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
		})
		var parsed AuthsResponse
		if err := json.Unmarshal(resp.Body, &parsed); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if len(parsed.Auths) != 1 || parsed.Auths[0].Unavailable || parsed.Auths[0].Status != "active" || parsed.Auths[0].NextRetryAfter != "" {
			t.Fatalf("expected normalized active auth, got %+v", parsed.Auths)
		}

		// RunOnce triggers warmup and invokes ResetCooldown.
		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed:       true,
				PrimaryWindow: nil,
			}, nil
		}

		s.RunOnce(context.Background())
		if atomic.LoadInt32(&resetCalls) != 1 || atomic.LoadInt32(&triggers) != 1 {
			t.Fatalf("expected 1 ResetCooldown and 1 trigger, got reset=%d triggers=%d", resetCalls, triggers)
		}
	})

	t.Run("upstream-recovered future cooldown triggers after ResetCooldown", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 4, 47, 0, 0, time.UTC)
		futureRetry := now.Add(25 * time.Minute).Format(time.RFC3339)

		var resetCalls int32
		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{
				{
					AuthIndex:      "recovered-1",
					Name:           "c2.json",
					Provider:       "codex",
					Status:         "error",
					Unavailable:    true,
					NextRetryAfter: futureRetry,
				},
			},
			resetFn: func(authIndex string) error {
				atomic.AddInt32(&resetCalls, 1)
				return nil
			},
		}

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
	s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  17998,
					ResetAt:            now.Add(17998 * time.Second).Unix(),
				},
			}, nil
		}

		s.RunOnce(context.Background())
		if atomic.LoadInt32(&resetCalls) != 1 || atomic.LoadInt32(&triggers) != 1 {
			t.Fatalf("expected ResetCooldown + trigger for upstream-recovered auth, got reset=%d triggers=%d", resetCalls, triggers)
		}
	})

	t.Run("active cooldown wakes at retry/reset + delay instead of scan_minutes", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
		retryAt := now.Add(20 * time.Minute)

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{
				{
					AuthIndex:      "active-cool",
					Provider:       "codex",
					Status:         "error",
					Unavailable:    true,
					NextRetryAfter: retryAt.Format(time.RFC3339),
				},
			},
		}

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0
		cfg.AutoWarmupScanMinutes = 60

		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			t.Errorf("must not trigger while 5h is 100%%")
			return TriggerResponse{OK: true}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed:      false,
				LimitReached: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        100,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  1200,
					ResetAt:            retryAt.Unix(),
				},
			}, nil
		}

		nextWake := s.RunOnce(context.Background())
		expectedWake := retryAt.Add(60 * time.Second)
		if !nextWake.Equal(expectedWake) {
			t.Fatalf("expected nextWake=%s (retry+delay), got %s", expectedWake.Format(time.RFC3339), nextWake.Format(time.RFC3339))
		}
	})

	t.Run("idle 5h with active 6-day weekly does not set misleading 6-day nextAutoWarmupAt", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 4, 45, 0, 0, time.UTC)
		weeklyReset := now.Add(6 * 24 * time.Hour)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		s := NewScheduler(cfg, stubHostAuthClient{}, nil, nil)
		s.recordUsageResult("idle-5h", &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        0,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  17995, // idle 5h!
				ResetAt:            now.Add(17995 * time.Second).Unix(),
			},
			SecondaryWindow: &WhamWindow{
				UsedPercent:        35,
				LimitWindowSeconds: 604800,
				ResetAfterSeconds:  518400,
				ResetAt:            weeklyReset.Unix(),
			},
		}, nil, now, 60*time.Second, false)

		q := s.QuotaFor("idle-5h")
		if q == nil || q.NextAutoWarmupAt != "" {
			t.Fatalf("expected empty NextAutoWarmupAt when 5h is already idle, got %+v", q)
		}
	})

	t.Run("RefreshQuotasAsync is non-blocking and clears quota_refreshing on completion", func(t *testing.T) {
		gate := make(chan struct{})
		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{
				{AuthIndex: "slow-1", Provider: "codex"},
			},
		}

		cfg := DefaultConfig()
		h := NewHandler(cfg, NewNonceStore(), authClient)
		s := NewScheduler(cfg, authClient, nil, h.Trigger)
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			<-gate
			return &WhamUsageSnapshot{Allowed: true}, nil
		}
		h.SetScheduler(s)
		defer s.Stop()

		start := time.Now()
		resp1 := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodGet,
			Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
		})
		if time.Since(start) > 200*time.Millisecond {
			t.Fatalf("GET /auths blocked on slow usageFetcher (%v)", time.Since(start))
		}
		var out1 AuthsResponse
		if err := json.Unmarshal(resp1.Body, &out1); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if !out1.QuotaRefreshing {
			t.Fatal("expected quota_refreshing=true while fetch is blocked")
		}

		close(gate)
		deadline := time.Now().Add(2 * time.Second)
		for {
			resp2 := h.HandleManagement(abi.ManagementRequest{
				Method: http.MethodGet,
				Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
			})
			var out2 AuthsResponse
			_ = json.Unmarshal(resp2.Body, &out2)
			if !out2.QuotaRefreshing {
				if len(out2.Auths) != 1 || out2.Auths[0].Quota == nil {
					t.Fatalf("expected populated quota after completion, got %+v", out2.Auths)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for quota_refreshing to become false")
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

func TestV040HardeningCircuitBreakerRetryAndZeroDoubleTap(t *testing.T) {
	t.Run("401 token_revoked trips circuit breaker and auto-recovers on token fingerprint change", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "revoked-1", Provider: "codex"}},
		}

		currentFP := "fp-old-token"
		var usageCalls int32
		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.identityFn = func(authIndex string) AuthIdentity { return AuthIdentity{TokenFP: currentFP} }
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			atomic.AddInt32(&usageCalls, 1)
			if currentFP == "fp-old-token" {
				return nil, &UsageHTTPError{StatusCode: http.StatusUnauthorized, Body: "token_revoked"}
			}
			return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
		}

		// Pass 1: hits 401 -> trips circuit breaker.
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&usageCalls) != 1 || atomic.LoadInt32(&triggers) != 0 {
			t.Fatalf("expected 1 usage call and 0 triggers, got usage=%d triggers=%d", usageCalls, triggers)
		}
		q := s.QuotaFor("revoked-1")
		if q == nil || !q.AuthRevoked || !q.AutoWarmupPaused || q.AutoWarmupPauseReason != pauseReasonTokenRevoked {
			t.Fatalf("expected token_revoked pause state, got %+v", q)
		}

		// Pass 2 (2 hours later, same token): ZERO outbound usage or trigger calls!
		now = now.Add(2 * time.Hour)
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&usageCalls) != 1 || atomic.LoadInt32(&triggers) != 0 {
			t.Fatalf("circuit breaker must block all outbound calls until re-login, got usage=%d triggers=%d", usageCalls, triggers)
		}

		// Simulate user re-login -> local token fingerprint changes -> auto-recovers and triggers!
		currentFP = "fp-new-token"
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&usageCalls) != 2 || atomic.LoadInt32(&triggers) != 1 {
			t.Fatalf("expected auto-recovery on token change, got usage=%d triggers=%d", usageCalls, triggers)
		}
		qAfter := s.QuotaFor("revoked-1")
		if qAfter == nil || qAfter.AuthRevoked || qAfter.AutoWarmupPaused {
			t.Fatalf("expected pause cleared after recovery, got %+v", qAfter)
		}
	})

	t.Run("transient failures stop after 3 attempts and clear when window becomes active", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "flaky-1", Provider: "codex"}},
		}

		var triggers int32
		windowNowActive := false
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: false, StatusCode: 502, Error: "upstream failed"}
		})
		s.now = func() time.Time { return now }
		s.randDur = func(min, max time.Duration) time.Duration { return max }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			if windowNowActive {
				return &WhamUsageSnapshot{
					Allowed: true,
					PrimaryWindow: &WhamWindow{
						UsedPercent:        5,
						LimitWindowSeconds: 18000,
						ResetAfterSeconds:  14400,
						ResetAt:            now.Add(4 * time.Hour).Unix(),
					},
				}, nil
			}
			return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
		}

		// Failure 1 -> backoff 5m.
		s.RunOnce(context.Background())
		now = now.Add(6 * time.Minute)
		// Failure 2 -> backoff 15m.
		s.RunOnce(context.Background())
		now = now.Add(16 * time.Minute)
		// Failure 3 -> pauses this cycle.
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 3 {
			t.Fatalf("expected 3 attempts before pause, got %d", triggers)
		}
		q := s.QuotaFor("flaky-1")
		if q == nil || !q.AutoWarmupPaused || q.AutoWarmupPauseReason != pauseReasonTransientFailures {
			t.Fatalf("expected transient pause after 3 failures, got %+v", q)
		}

		// 1 hour later: still paused -> zero 4th attempt.
		now = now.Add(1 * time.Hour)
		s.RunOnce(context.Background())
		if atomic.LoadInt32(&triggers) != 3 {
			t.Fatalf("expected no 4th attempt while cycle paused, got %d", triggers)
		}

		// Normal traffic activates the window -> pause clears automatically.
		windowNowActive = true
		now = now.Add(2 * time.Hour)
		s.RunOnce(context.Background())
		qCleared := s.QuotaFor("flaky-1")
		if qCleared == nil || qCleared.AutoWarmupPaused {
			t.Fatalf("expected pause cleared once window becomes active, got %+v", qCleared)
		}
	})

	t.Run("429 usage_limit_reached schedules reset instead of burning transient retries", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
		retryAt := now.Add(45 * time.Minute)
		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "rl-1", Provider: "codex", NextRetryAfter: retryAt.Format(time.RFC3339)}},
		}

		var triggers int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			atomic.AddInt32(&triggers, 1)
			return TriggerResponse{OK: false, StatusCode: 429, Error: "usage_limit_reached"}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
		}

		nextWake := s.RunOnce(context.Background())
		expected := retryAt.Add(60 * time.Second)
		if !nextWake.Equal(expected) {
			t.Fatalf("expected 429 nextWake=%s, got %s", expected.Format(time.RFC3339), nextWake.Format(time.RFC3339))
		}
		if s.states["rl-1"].cycleRetryCount != 0 {
			t.Fatalf("429 must not burn transient cycleRetryCount, got %d", s.states["rl-1"].cycleRetryCount)
		}
		if !s.states["rl-1"].rateLimitUntil.Equal(expected) || !s.states["rl-1"].backoffUntil.IsZero() {
			t.Fatalf("expected rateLimitUntil=%s and empty backoffUntil, got rl=%s bo=%s", expected.Format(time.RFC3339), s.states["rl-1"].rateLimitUntil, s.states["rl-1"].backoffUntil)
		}
	})

	t.Run("zero post-warmup wham/usage double-tap and per-account random jitter", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 180

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "jitter-1", Provider: "codex"}},
		}

		var usageCalls int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			return TriggerResponse{OK: true, StatusCode: 200}
		})
		s.now = func() time.Time { return now }
		s.randDur = func(min, max time.Duration) time.Duration { return 120 * time.Second }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			atomic.AddInt32(&usageCalls, 1)
			return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
		}

		s.RunOnce(context.Background())
		// Exactly 1 pre-warmup wham/usage check, ZERO post-warmup double-tap!
		if atomic.LoadInt32(&usageCalls) != 1 {
			t.Fatalf("expected exactly 1 usage call (zero post-warmup double-tap), got %d", usageCalls)
		}
		q := s.QuotaFor("jitter-1")
		expectedNext := now.Add(5*time.Hour + 60*time.Second + 120*time.Second).Format(time.RFC3339)
		if q == nil || !q.WindowActive || q.NextAutoWarmupAt != expectedNext {
			t.Fatalf("expected optimistic active window + nextAutoWarmupAt=%s, got %+v", expectedNext, q)
		}
	})
}

func TestV042FullErrorDetailPreservation(t *testing.T) {
	t.Run("long wham/usage 401 JSON preserved in CheckErrorDetail while CheckError stays concise", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)
		longMsg := "Encountered invalidated oauth token for user; " + strings.Repeat("diagnostic context ", 15)
		rawBody, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"code":    "token_revoked",
				"message": longMsg,
			},
		})
		authJSON, _ := json.Marshal(map[string]any{
			"type":         "codex",
			"access_token": "tok-revoked",
		})
		usageClient := &stubUsageClient{
			authFiles: map[string]abi.HostAuthGetResponse{
				"acc-401": {AuthIndex: "acc-401", JSON: authJSON},
			},
			httpResp: abi.HostHTTPDoResponse{
				StatusCode: http.StatusUnauthorized,
				Body:       rawBody,
			},
		}

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "acc-401", Provider: "codex"}},
		}
		s := NewScheduler(cfg, authClient, usageClient, nil)
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0

		s.RunOnce(context.Background())

		q := s.QuotaFor("acc-401")
		if q == nil || !q.AutoWarmupPaused {
			t.Fatalf("expected paused quota status, got %+v", q)
		}
		if !strings.Contains(q.CheckErrorDetail, string(rawBody)) {
			t.Fatalf("expected full raw JSON in CheckErrorDetail, got %q", q.CheckErrorDetail)
		}
		if len([]rune(q.CheckError)) > maxErrorSummaryRunes+1 {
			t.Fatalf("expected concise CheckError <= %d runes, got %d: %q", maxErrorSummaryRunes, len([]rune(q.CheckError)), q.CheckError)
		}
		if !strings.Contains(q.CheckError, "token_revoked") {
			t.Fatalf("expected token_revoked in concise CheckError, got %q", q.CheckError)
		}
	})

	t.Run("auto-warmup failure preserves last_auto_warmup_error_detail and clears on success", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)
		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupJitterSeconds = 0

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "auto-detail-1", Provider: "codex"}},
		}

		longDetail := `{"error":{"type":"server_error","message":"` + strings.Repeat("upstream failure detail ", 15) + `"}}`
		succeed := false
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			if !succeed {
				return TriggerResponse{
					OK:          false,
					StatusCode:  http.StatusBadGateway,
					Error:       "upstream failed: server_error",
					ErrorDetail: longDetail,
				}
			}
			return TriggerResponse{OK: true, StatusCode: http.StatusOK}
		})
		s.now = func() time.Time { return now }
		s.randDur = func(min, max time.Duration) time.Duration { return max }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
		}

		s.RunOnce(context.Background())
		qFail := s.QuotaFor("auto-detail-1")
		if qFail == nil || qFail.LastAutoWarmupOK || qFail.LastAutoWarmupErrorDetail != longDetail {
			t.Fatalf("expected LastAutoWarmupErrorDetail preserved on failure, got %+v", qFail)
		}

		now = now.Add(6 * time.Minute)
		succeed = true
		s.RunOnce(context.Background())
		qOK := s.QuotaFor("auto-detail-1")
		if qOK == nil || !qOK.LastAutoWarmupOK || qOK.LastAutoWarmupErrorDetail != "" || qOK.LastAutoWarmupError != "" {
			t.Fatalf("expected LastAutoWarmupErrorDetail cleared on success, got %+v", qOK)
		}
	})
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

type countingAuthClient struct {
	files  []abi.HostAuthFileEntry
	calls  atomic.Int32
	onList chan struct{}
	listFn func()
}

func (c *countingAuthClient) ListAuthFiles() ([]abi.HostAuthFileEntry, error) {
	if c.listFn != nil {
		c.listFn()
	}
	c.calls.Add(1)
	if c.onList != nil {
		select {
		case c.onList <- struct{}{}:
		default:
		}
	}
	return c.files, nil
}

func (c *countingAuthClient) ListAuthModels() ([]abi.HostAuthModelsEntry, error) {
	return nil, nil
}

func (c *countingAuthClient) ResetCooldown(authIndex string) error {
	return nil
}

type logRecord struct {
	level   string
	message string
	fields  map[string]any
}

type recordingLogger struct {
	mu      sync.Mutex
	records []logRecord
}

func (l *recordingLogger) Log(level, message string, fields map[string]any) {
	cp := make(map[string]any, len(fields))
	for k, v := range fields {
		cp[k] = v
	}
	l.mu.Lock()
	l.records = append(l.records, logRecord{
		level:   level,
		message: message,
		fields:  cp,
	})
	l.mu.Unlock()
}

func (l *recordingLogger) snapshot() []logRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]logRecord, len(l.records))
	copy(out, l.records)
	return out
}

func waitForSignal(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func assertNoSignal(t *testing.T, ch <-chan struct{}, wait time.Duration, desc string) {
	t.Helper()
	select {
	case <-ch:
		t.Fatalf("unexpected %s", desc)
	case <-time.After(wait):
	}
}

func schedulerLoopState(s *Scheduler) (running, paused, stopped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancel != nil, s.paused, s.stopped
}

func TestSchedulerReconfigurePreservesRuntimeOnUnchangedConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = false

	authClient := &countingAuthClient{onList: make(chan struct{}, 8)}
	s := NewScheduler(cfg, authClient, nil, nil)
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true}, nil
	}
	defer s.Stop()

	s.ApplyConfig(cfg)
	if authClient.calls.Load() != 0 {
		t.Fatalf("expected 0 scans while disabled, got %d", authClient.calls.Load())
	}

	s.SetRuntime(boolPtr(true), "custom", "high", "runtime-prompt", intPtr(30), intPtr(0), intPtr(15), false)
	waitForSignal(t, authClient.onList, "initial scan after SetRuntime")
	assertNoSignal(t, authClient.onList, 100*time.Millisecond, "duplicate scan after initial start")
	if got := authClient.calls.Load(); got != 1 {
		t.Fatalf("expected 1 scan before Reconfigure, got %d", got)
	}

	// Unchanged plugin config (e.g. unrelated config.yaml edit) keeps runtime overrides and avoids wakeup.
	s.Reconfigure(cfg)
	assertNoSignal(t, authClient.onList, 120*time.Millisecond, "wakeup on unchanged Reconfigure")
	if got := authClient.calls.Load(); got != 1 {
		t.Fatalf("expected scan count to remain 1, got %d", got)
	}

	st := s.Status()
	if !st.Enabled || st.Model != "custom" || st.ReasoningEffort != "high" || st.Prompt != "runtime-prompt" || st.DelaySeconds != 30 || st.JitterSeconds != 0 || st.ScanMinutes != 15 {
		t.Fatalf("expected runtime overrides preserved, got %+v", st)
	}
}

func TestSchedulerReconfigureAppliesChangedConfigFieldsOnly(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	resetAt := now.Add(3 * time.Hour)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = false
	cfg.AutoWarmupDelaySeconds = 60
	cfg.AutoWarmupJitterSeconds = 0
	cfg.AutoWarmupScanMinutes = 60
	cfg.DefaultModel = "model-a"

	authClient := &countingAuthClient{
		files:  []abi.HostAuthFileEntry{{AuthIndex: "codex-1", Provider: "codex"}},
		onList: make(chan struct{}, 8),
	}
	s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		return TriggerResponse{OK: true, StatusCode: http.StatusOK}
	})
	s.stagger = 0
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        10,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  10800,
				ResetAt:            resetAt.Unix(),
			},
		}, nil
	}
	defer s.Stop()

	s.ApplyConfig(cfg)
	s.EnsureFreshQuotas(authClient.files)

	// Override enabled in runtime only.
	s.SetRuntime(boolPtr(true), "", "", "", nil, nil, nil, false)
	waitForSignal(t, authClient.onList, "initial scan after SetRuntime")

	// Changing only default_model updates model while keeping enabled=true.
	cfgModel := cfg
	cfgModel.DefaultModel = "model-b"
	s.Reconfigure(cfgModel)
	st := s.Status()
	if st.Model != "model-b" || !st.Enabled {
		t.Fatalf("expected model=model-b and enabled=true, got %+v", st)
	}
	waitForSignal(t, authClient.onList, "wakeup on model change")

	// Changing delay_seconds recomputes cached nextAutoWarmupAt immediately.
	cfgTiming := cfgModel
	cfgTiming.AutoWarmupDelaySeconds = 120
	s.Reconfigure(cfgTiming)
	q := s.QuotaFor("codex-1")
	if q == nil || q.NextAutoWarmupAt == "" {
		t.Fatalf("expected populated NextAutoWarmupAt, got %+v", q)
	}
	parsedNext, err := time.Parse(time.RFC3339, q.NextAutoWarmupAt)
	if err != nil {
		t.Fatalf("parse NextAutoWarmupAt %q: %v", q.NextAutoWarmupAt, err)
	}
	expectedNext := resetAt.Add(120 * time.Second)
	if !parsedNext.Equal(expectedNext) {
		t.Fatalf("expected NextAutoWarmupAt=%s, got %s", expectedNext.Format(time.RFC3339), q.NextAutoWarmupAt)
	}
	waitForSignal(t, authClient.onList, "wakeup on timing change")

	// Sync config enabled=true (matches runtime), then flip to false to stop the loop.
	cfgEnabled := cfgTiming
	cfgEnabled.AutoWarmupEnabled = true
	s.Reconfigure(cfgEnabled)
	if !s.Status().Enabled {
		t.Fatal("expected enabled=true after syncing config baseline")
	}

	cfgDisabled := cfgEnabled
	cfgDisabled.AutoWarmupEnabled = false
	s.Reconfigure(cfgDisabled)
	if s.Status().Enabled {
		t.Fatal("expected enabled=false after Reconfigure disabled auto-warmup")
	}
	if running, _, _ := schedulerLoopState(s); running {
		t.Fatal("expected background loop stopped after disabling via Reconfigure")
	}
	assertNoSignal(t, authClient.onList, 100*time.Millisecond, "scan after disabling via Reconfigure")
}

func TestSchedulerReconfigureEchoSkipsDuplicateWakeupAndJitterReroll(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	resetAt := now.Add(3 * time.Hour)

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = false
	cfg.AutoWarmupDelaySeconds = 60
	cfg.AutoWarmupJitterSeconds = 180
	cfg.AutoWarmupScanMinutes = 60

	var jitterRolls atomic.Int32
	authClient := &countingAuthClient{
		files:  []abi.HostAuthFileEntry{{AuthIndex: "codex-1", Provider: "codex"}},
		onList: make(chan struct{}, 8),
	}
	s := NewScheduler(cfg, authClient, nil, nil)
	s.stagger = 0
	s.randDur = func(min, max time.Duration) time.Duration {
		n := jitterRolls.Add(1)
		return time.Duration(n*10) * time.Second
	}
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        5,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  10800,
				ResetAt:            resetAt.Unix(),
			},
		}, nil
	}
	defer s.Stop()

	s.ApplyConfig(cfg)
	s.EnsureFreshQuotas(authClient.files)

	s.SetRuntime(boolPtr(true), "gpt-5.4", "medium", "hi", intPtr(45), intPtr(120), intPtr(30), false)
	waitForSignal(t, authClient.onList, "initial scan after SetRuntime")
	assertNoSignal(t, authClient.onList, 100*time.Millisecond, "duplicate scan after SetRuntime")

	rollsBefore := jitterRolls.Load()
	callsBefore := authClient.calls.Load()
	s.mu.Lock()
	jitterBefore := s.states["codex-1"].jitterOffset
	s.mu.Unlock()
	if rollsBefore != 2 || jitterBefore != 20*time.Second || callsBefore != 1 {
		t.Fatalf("unexpected state before echo: rolls=%d jitter=%v calls=%d", rollsBefore, jitterBefore, callsBefore)
	}

	// Simulate async PATCH reload delivering the exact same settings already active in runtime.
	echoCfg := cfg
	echoCfg.AutoWarmupEnabled = true
	echoCfg.DefaultModel = "gpt-5.4"
	echoCfg.DefaultReasoningEffort = "medium"
	echoCfg.Prompt = "hi"
	echoCfg.AutoWarmupDelaySeconds = 45
	echoCfg.AutoWarmupJitterSeconds = 120
	echoCfg.AutoWarmupScanMinutes = 30
	s.Reconfigure(echoCfg)

	assertNoSignal(t, authClient.onList, 120*time.Millisecond, "duplicate wakeup on echo Reconfigure")
	s.mu.Lock()
	jitterAfter := s.states["codex-1"].jitterOffset
	s.mu.Unlock()
	if jitterRolls.Load() != rollsBefore || jitterAfter != jitterBefore {
		t.Fatalf("echo Reconfigure must not reroll jitter: rolls %d->%d jitter %v->%v", rollsBefore, jitterRolls.Load(), jitterBefore, jitterAfter)
	}
	if authClient.calls.Load() != callsBefore {
		t.Fatalf("echo Reconfigure must not trigger extra scan: calls %d->%d", callsBefore, authClient.calls.Load())
	}

	// Baseline was synced, so a subsequent config change to false takes effect.
	offCfg := echoCfg
	offCfg.AutoWarmupEnabled = false
	s.Reconfigure(offCfg)
	if s.Status().Enabled {
		t.Fatal("expected enabled=false after subsequent config disable")
	}
}

func TestSchedulerQuiescePauseAndRollbackResume(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true

	authClient := &countingAuthClient{onList: make(chan struct{}, 8)}
	s := NewScheduler(cfg, authClient, nil, nil)
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true}, nil
	}
	defer s.Stop()

	s.ApplyConfig(cfg)
	waitForSignal(t, authClient.onList, "initial scan on ApplyConfig")

	s.Pause()
	if running, paused, stopped := schedulerLoopState(s); running || !paused || stopped {
		t.Fatalf("expected paused non-stopped loop, got running=%v paused=%v stopped=%v", running, paused, stopped)
	}
	callsAfterPause := authClient.calls.Load()

	// SetRuntime must not restart the loop while paused.
	s.SetRuntime(boolPtr(true), "", "", "", nil, nil, nil, true)
	if running, paused, stopped := schedulerLoopState(s); running || !paused || stopped {
		t.Fatalf("expected loop to stay paused after SetRuntime, got running=%v paused=%v stopped=%v", running, paused, stopped)
	}
	assertNoSignal(t, authClient.onList, 100*time.Millisecond, "scan while paused after SetRuntime")
	if authClient.calls.Load() != callsAfterPause {
		t.Fatalf("expected no scan while paused, calls %d->%d", callsAfterPause, authClient.calls.Load())
	}

	// Rollback Reconfigure with identical config resumes the loop once.
	s.Reconfigure(cfg)
	waitForSignal(t, authClient.onList, "resumed scan after rollback Reconfigure")
	assertNoSignal(t, authClient.onList, 100*time.Millisecond, "duplicate scan after rollback resume")
	if running, paused, stopped := schedulerLoopState(s); !running || paused || stopped {
		t.Fatalf("expected running unpaused loop after rollback, got running=%v paused=%v stopped=%v", running, paused, stopped)
	}

	// Stop is permanent; Pause and Reconfigure must not clear stopped or restart the loop.
	s.Stop()
	s.Pause()
	if running, _, stopped := schedulerLoopState(s); running || !stopped {
		t.Fatalf("expected permanently stopped loop, got running=%v stopped=%v", running, stopped)
	}
	callsAfterStop := authClient.calls.Load()

	s.Reconfigure(cfg)
	assertNoSignal(t, authClient.onList, 100*time.Millisecond, "scan after Reconfigure on stopped scheduler")
	if running, _, stopped := schedulerLoopState(s); running || !stopped {
		t.Fatalf("expected loop to remain stopped after Reconfigure, got running=%v stopped=%v", running, stopped)
	}
	if authClient.calls.Load() != callsAfterStop {
		t.Fatalf("expected no scan after Stop, calls %d->%d", callsAfterStop, authClient.calls.Load())
	}
}

func TestSchedulerLoggerEmitsLifecycleWithoutSecrets(t *testing.T) {
	const (
		secretKey          = "sk-super-secret-api-key"
		secretPrompt       = "secret-prompt-token-xyz"
		secretInstructions = "secret-instructions-token-xyz"
		runtimePrompt      = "another-secret-runtime-prompt"
	)

	cfg := DefaultConfig()
	cfg.APIKey = secretKey
	cfg.Prompt = secretPrompt
	cfg.Instructions = secretInstructions
	cfg.AutoWarmupEnabled = false
	cfg.DefaultModel = "model-1"

	authClient := &countingAuthClient{onList: make(chan struct{}, 8)}
	logger := &recordingLogger{}
	s := NewScheduler(cfg, authClient, nil, nil)
	s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true}, nil
	}
	// Calling s.Status() inside the logger confirms log callbacks run outside s.mu.
	s.SetLogger(func(level, message string, fields map[string]any) {
		_ = s.Status()
		logger.Log(level, message, fields)
	})
	defer s.Stop()

	s.ApplyConfig(cfg)
	// Unchanged reconfigure must not emit a log record.
	s.Reconfigure(cfg)

	s.SetRuntime(boolPtr(true), "", "", runtimePrompt, nil, nil, nil, false)
	waitForSignal(t, authClient.onList, "scan after SetRuntime")

	cfgModel := cfg
	cfgModel.DefaultModel = "model-2"
	s.Reconfigure(cfgModel)

	// Echo of runtime enabled=true must not emit a log record.
	cfgEcho := cfgModel
	cfgEcho.AutoWarmupEnabled = true
	s.Reconfigure(cfgEcho)

	// Turning enabled off via config logs enabled=false.
	cfgOff := cfgEcho
	cfgOff.AutoWarmupEnabled = false
	s.Reconfigure(cfgOff)

	s.Pause()
	s.Pause() // idempotent
	s.Stop()
	s.Stop() // idempotent

	recs := logger.snapshot()
	wantEvents := []string{"register", "runtime", "reconfigure", "reconfigure", "pause", "stop"}
	if len(recs) != len(wantEvents) {
		t.Fatalf("expected %d log records %v, got %d: %+v", len(wantEvents), wantEvents, len(recs), recs)
	}
	for i, want := range wantEvents {
		rec := recs[i]
		if rec.level != "info" {
			t.Fatalf("record %d: expected level=info, got %q", i, rec.level)
		}
		if got, _ := rec.fields["event"].(string); got != want {
			t.Fatalf("record %d: expected event=%q, got %q (fields=%+v)", i, want, got, rec.fields)
		}
		for _, forbidden := range []string{"api_key", "prompt", "instructions"} {
			if _, exists := rec.fields[forbidden]; exists {
				t.Fatalf("record %d (%s) leaked forbidden field %q", i, want, forbidden)
			}
		}
		rawFields, err := json.Marshal(rec.fields)
		if err != nil {
			t.Fatalf("marshal record %d fields: %v", i, err)
		}
		combined := rec.message + " " + string(rawFields)
		for _, secret := range []string{secretKey, secretPrompt, secretInstructions, runtimePrompt} {
			if strings.Contains(combined, secret) {
				t.Fatalf("record %d (%s) leaked secret %q in %s", i, want, secret, combined)
			}
		}
	}
	if enabled, ok := recs[3].fields["enabled"].(bool); !ok || enabled {
		t.Fatalf("expected disable reconfigure record to log enabled=false, got %+v", recs[3].fields)
	}
}

func TestSchedulerConcurrentLifecycleAndRefresh(t *testing.T) {
	t.Run("disable does not block on slow refresh while pause drains it", func(t *testing.T) {
		gate := make(chan struct{})
		var closeOnce sync.Once
		closeGate := func() { closeOnce.Do(func() { close(gate) }) }
		entered := make(chan struct{}, 1)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		authClient := &countingAuthClient{onList: make(chan struct{}, 8)}
		s := NewScheduler(cfg, authClient, nil, nil)
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-gate
			return &WhamUsageSnapshot{Allowed: true}, nil
		}
		defer s.Stop()
		defer closeGate()

		s.ApplyConfig(cfg)
		waitForSignal(t, authClient.onList, "initial scan")

		refreshFiles := []abi.HostAuthFileEntry{{AuthIndex: "slow-1", Provider: "codex"}}
		if !s.RefreshQuotasAsync(refreshFiles, false) {
			t.Fatal("expected RefreshQuotasAsync to report in-flight refresh")
		}
		waitForSignal(t, entered, "slow usageFetcher entry")

		// Disabling via SetRuntime detaches the loop without blocking on RefreshQuotasAsync.
		disableDone := make(chan struct{})
		go func() {
			s.SetRuntime(boolPtr(false), "", "", "", nil, nil, nil, false)
			close(disableDone)
		}()
		waitForSignal(t, disableDone, "SetRuntime(false) while refresh is blocked")
		if running, _, _ := schedulerLoopState(s); running {
			t.Fatal("expected loop stopped after SetRuntime(false)")
		}

		// Pause must wait for the in-flight RefreshQuotasAsync and reject new ones.
		pauseDone := make(chan struct{})
		go func() {
			s.Pause()
			close(pauseDone)
		}()
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, paused, _ := schedulerLoopState(s); paused {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for Pause to enter paused state")
			}
			time.Sleep(time.Millisecond)
		}
		assertNoSignal(t, pauseDone, 60*time.Millisecond, "Pause returning before slow refresh completes")
		if s.RefreshQuotasAsync([]abi.HostAuthFileEntry{{AuthIndex: "slow-2", Provider: "codex"}}, false) {
			t.Fatal("expected RefreshQuotasAsync to reject new work while paused")
		}

		closeGate()
		waitForSignal(t, pauseDone, "Pause returning after slow refresh completes")
	})

	t.Run("concurrent transitions and refreshes have no race or overlapping loops", func(t *testing.T) {
		cfgOn := DefaultConfig()
		cfgOn.AutoWarmupEnabled = true
		cfgOff := cfgOn
		cfgOff.AutoWarmupEnabled = false

		var inFlight, maxInFlight atomic.Int32
		authClient := &countingAuthClient{
			listFn: func() {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(50 * time.Microsecond)
				inFlight.Add(-1)
			},
		}
		s := NewScheduler(cfgOn, authClient, nil, nil)
		s.stagger = 0
		s.usageFetcher = func(authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{Allowed: true}, nil
		}
		s.SetLogger(func(level, message string, fields map[string]any) {
			_ = s.Status()
		})
		defer s.Stop()

		s.ApplyConfig(cfgOn)

		var wg sync.WaitGroup
		var seq atomic.Int32
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 40; i++ {
					id := "r-" + strconv.Itoa(int(seq.Add(1)))
					s.RefreshQuotasAsync([]abi.HostAuthFileEntry{{AuthIndex: id, Provider: "codex"}}, false)
					time.Sleep(150 * time.Microsecond)
				}
			}()
		}
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 40; i++ {
					s.SetRuntime(boolPtr(false), "", "", "", nil, nil, nil, false)
					s.SetRuntime(boolPtr(true), "", "", "", nil, nil, nil, false)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				s.Pause()
				s.Reconfigure(cfgOn)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				s.Reconfigure(cfgOff)
				s.Reconfigure(cfgOn)
			}
		}()
		wg.Wait()

		s.mu.Lock()
		wantRunning := s.enabled && !s.paused && !s.stopped
		gotRunning := s.cancel != nil
		s.mu.Unlock()
		if gotRunning != wantRunning {
			t.Fatalf("loop state diverged after concurrent transitions: running=%v want=%v", gotRunning, wantRunning)
		}
		if got := maxInFlight.Load(); got > 1 {
			t.Fatalf("expected non-overlapping runLoop scans (maxInFlight<=1), got %d", got)
		}

		// Stop concurrently with lifecycle calls and refreshes must not race or restart.
		wg.Add(4)
		go func() { defer wg.Done(); s.Stop() }()
		go func() { defer wg.Done(); s.SetRuntime(boolPtr(true), "", "", "", nil, nil, nil, true) }()
		go func() { defer wg.Done(); s.Reconfigure(cfgOn) }()
		go func() {
			defer wg.Done()
			id := "r-" + strconv.Itoa(int(seq.Add(1)))
			s.RefreshQuotasAsync([]abi.HostAuthFileEntry{{AuthIndex: id, Provider: "codex"}}, false)
		}()
		wg.Wait()

		if running, _, stopped := schedulerLoopState(s); running || !stopped {
			t.Fatalf("expected permanently stopped loop after concurrent Stop, got running=%v stopped=%v", running, stopped)
		}
	})
}

func TestSchedulerRateLimitUntilContinuesProbingAndRecovers(t *testing.T) {
	t.Run("lagging snapshot stays blocked then recovers after observing exhaustion", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
		reset5h := now.Add(17995 * time.Second).Unix()
		resetWeekly := now.Add(72 * time.Hour).Unix()
		detailReset := now.Add(4 * time.Hour)

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0
		cfg.AutoWarmupScanMinutes = 15

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{
				AuthIndex:      "rl-probe",
				Provider:       "codex",
				NextRetryAfter: now.Add(72 * time.Hour).Format(time.RFC3339),
			}},
		}

		mode := "lag"
		var usageCalls, triggers atomic.Int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			n := triggers.Add(1)
			if n == 1 {
				return TriggerResponse{
					OK:          false,
					StatusCode:  http.StatusTooManyRequests,
					ErrorCode:   ErrCodeUsageLimitWeekly,
					Error:       "周限额已耗尽",
					ErrorDetail: `{"error":{"type":"usage_limit_reached","resets_at":` + strconv.FormatInt(detailReset.Unix(), 10) + `}}`,
				}
			}
			return TriggerResponse{OK: true, StatusCode: http.StatusOK}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			usageCalls.Add(1)
			if mode == "exhausted" {
				return &WhamUsageSnapshot{
					Allowed:      false,
					LimitReached: true,
					SecondaryWindow: &WhamWindow{
						UsedPercent:        100,
						LimitWindowSeconds: 604800,
						ResetAfterSeconds:  259200,
						ResetAt:            resetWeekly,
					},
				}, nil
			}
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  17995,
					ResetAt:            reset5h,
				},
			}, nil
		}

		// Pass 1: triggers and records rateLimitUntil from resets_at (not 72h NextRetryAfter).
		s.RunOnce(context.Background())
		expectedRL := detailReset.Add(60 * time.Second)
		if triggers.Load() != 1 || usageCalls.Load() != 1 {
			t.Fatalf("expected 1 trigger and 1 usage call, got trig=%d usage=%d", triggers.Load(), usageCalls.Load())
		}
		q1 := s.QuotaFor("rl-probe")
		if q1 == nil || q1.RateLimitUntil == "" || q1.BackoffUntil != "" {
			t.Fatalf("expected RateLimitUntil=%s and empty BackoffUntil, got %+v", expectedRL.Format(time.RFC3339), q1)
		}
		parsedRL, err := time.Parse(time.RFC3339, q1.RateLimitUntil)
		if err != nil || !parsedRL.Equal(expectedRL) {
			t.Fatalf("expected RateLimitUntil=%s, got %q (err=%v)", expectedRL.Format(time.RFC3339), q1.RateLimitUntil, err)
		}

		// Pass 2 (+16m): probes wham/usage, lagging snapshot matches rateLimitSnap -> no duplicate trigger.
		now = now.Add(16 * time.Minute)
		s.RunOnce(context.Background())
		if usageCalls.Load() != 2 || triggers.Load() != 1 {
			t.Fatalf("expected probe without re-trigger on lag, got usage=%d trig=%d", usageCalls.Load(), triggers.Load())
		}

		// Pass 3 (+32m): observes exhausted snapshot.
		mode = "exhausted"
		now = now.Add(16 * time.Minute)
		s.RunOnce(context.Background())
		if usageCalls.Load() != 3 || triggers.Load() != 1 {
			t.Fatalf("expected 0 trigger while exhausted, got usage=%d trig=%d", usageCalls.Load(), triggers.Load())
		}

		// Pass 4 (+48m): snapshot becomes eligible again -> clears rateLimitUntil and triggers immediately.
		mode = "recovered"
		now = now.Add(16 * time.Minute)
		s.RunOnce(context.Background())
		if usageCalls.Load() != 4 || triggers.Load() != 2 {
			t.Fatalf("expected recovery trigger after exhaustion cleared, got usage=%d trig=%d", usageCalls.Load(), triggers.Load())
		}
		if q4 := s.QuotaFor("rl-probe"); q4 == nil || q4.RateLimitUntil != "" {
			t.Fatalf("expected RateLimitUntil cleared, got %+v", q4)
		}
	})

	t.Run("recovers on reset_at change without observing exhausted snapshot", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
		resetAt := now.Add(17995 * time.Second).Unix()

		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0
		cfg.AutoWarmupScanMinutes = 15

		authClient := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "rl-reset", Provider: "codex"}},
		}
		var triggers atomic.Int32
		s := NewScheduler(cfg, authClient, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			if triggers.Add(1) == 1 {
				return TriggerResponse{
					OK:          false,
					StatusCode:  http.StatusTooManyRequests,
					ErrorCode:   ErrCodeUsageLimit5h,
					ErrorDetail: `{"error":{"type":"usage_limit_reached","resets_in_seconds":7200}}`,
				}
			}
			return TriggerResponse{OK: true, StatusCode: http.StatusOK}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.triggerStaggerMin = 0
		s.triggerStaggerMax = 0
		s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        0,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  17995,
					ResetAt:            resetAt,
				},
			}, nil
		}

		s.RunOnce(context.Background())
		if triggers.Load() != 1 {
			t.Fatalf("expected 1 trigger, got %d", triggers.Load())
		}

		now = now.Add(16 * time.Minute)
		resetAt += 3600
		s.RunOnce(context.Background())
		if triggers.Load() != 2 {
			t.Fatalf("expected recovery trigger on reset_at change, got %d", triggers.Load())
		}
	})

	t.Run("cold RecordRateLimit without prior quota seeds snapshot then recovers on change", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
		cfg := DefaultConfig()
		cfg.AutoWarmupDelaySeconds = 60
		cfg.AutoWarmupJitterSeconds = 0
		s := NewScheduler(cfg, stubHostAuthClient{}, nil, nil)
		s.now = func() time.Time { return now }

		s.RecordRateLimit("rl-cold", `{"error":{"type":"usage_limit_reached","resets_in_seconds":7200}}`, "")
		if q := s.QuotaFor("rl-cold"); q == nil || q.RateLimitUntil == "" {
			t.Fatalf("expected RateLimitUntil set on cold RecordRateLimit, got %+v", q)
		}

		reset1 := now.Add(2 * time.Hour).Unix()
		snapLag := &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        80,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  7200,
				ResetAt:            reset1,
			},
		}
		// First eligible snapshot seeds rateLimitSnap without clearing.
		now = now.Add(10 * time.Minute)
		s.recordUsageResult("rl-cold", snapLag, nil, now, time.Minute, false)
		if q := s.QuotaFor("rl-cold"); q == nil || q.RateLimitUntil == "" {
			t.Fatalf("first eligible snapshot after cold 429 must seed baseline and keep RateLimitUntil, got %+v", q)
		}
		// Identical snapshot stays blocked.
		now = now.Add(10 * time.Minute)
		s.recordUsageResult("rl-cold", snapLag, nil, now, time.Minute, false)
		if q := s.QuotaFor("rl-cold"); q == nil || q.RateLimitUntil == "" {
			t.Fatalf("unchanged snapshot must keep RateLimitUntil, got %+v", q)
		}
		// Subsequent recovery (used_percent drop / reset_at shift) clears RateLimitUntil.
		now = now.Add(10 * time.Minute)
		s.recordUsageResult("rl-cold", &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        0,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  17995,
				ResetAt:            reset1 + 3600,
			},
		}, nil, now, time.Minute, false)
		if q := s.QuotaFor("rl-cold"); q == nil || q.RateLimitUntil != "" {
			t.Fatalf("expected RateLimitUntil cleared on recovery change after seeding baseline, got %+v", q)
		}
	})

	t.Run("cpa_api_key_invalid 401 does not trip AuthRevoked", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
		cfg := DefaultConfig()
		cfg.AutoWarmupEnabled = true
		cfg.AutoWarmupJitterSeconds = 0
		host := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "acc-key", Provider: "codex"}},
		}
		s := NewScheduler(cfg, host, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
			return TriggerResponse{
				OK:         false,
				StatusCode: http.StatusUnauthorized,
				ErrorCode:  ErrCodeCPAAPIKeyInvalid,
				Error:      "CPA 接口鉴权失败",
				ErrorHint:  "检查 api_key",
			}
		})
		s.now = func() time.Time { return now }
		s.stagger = 0
		s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
		}
		s.RunOnce(context.Background())
		q := s.QuotaFor("acc-key")
		if q == nil || q.AuthRevoked || q.LastAutoWarmupErrorCode != ErrCodeCPAAPIKeyInvalid || q.LastAutoWarmupErrorHint != "检查 api_key" {
			t.Fatalf("unexpected quota state for cpa_api_key_invalid: %+v", q)
		}
	})
}

func TestSchedulerForceRefreshBypassesCacheAndBackoffAndWakesOnRecovery(t *testing.T) {
	baseNow := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	var nowUnix atomic.Int64
	nowUnix.Store(baseNow.Add(10 * time.Second).Unix())

	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true
	files := []abi.HostAuthFileEntry{{AuthIndex: "acc-1", Provider: "codex"}}

	s := NewScheduler(cfg, stubHostAuthClient{files: files}, nil, nil)
	s.now = func() time.Time { return time.Unix(nowUnix.Load(), 0).UTC() }
	s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
	}
	s.states["acc-1"] = &accountScheduleState{
		hasQuota:                   true,
		allowed:                    false,
		limitReached:               true,
		lastCheckedAt:              baseNow,
		backoffUntil:               baseNow.Add(10 * time.Minute),
		rateLimitUntil:             baseNow.Add(2 * time.Hour),
		rateLimitObservedExhausted: true,
	}
	defer s.Stop()

	if s.RefreshQuotasAsync(files, false) {
		t.Fatal("expected non-force refresh skipped while inside TTL and backoff")
	}
	if !s.RefreshQuotasAsync(files, true) {
		t.Fatal("expected force refresh to bypass TTL and backoff")
	}

	waitForSignal(t, s.wakeup, "scheduler wakeup after async recovery")
	q := s.QuotaFor("acc-1")
	if q == nil || q.BackoffUntil != "" || q.RateLimitUntil != "" {
		t.Fatalf("expected backoffUntil and rateLimitUntil cleared, got %+v", q)
	}
}

func TestSchedulerIdentityAndModTimeTransitions(t *testing.T) {
	jwt := makeFakeJWT(map[string]any{
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-jwt",
			"chatgpt_plan_type":  "Plus",
		},
	})
	authJSON, _ := json.Marshal(map[string]any{
		"access_token": "tok-abc",
		"id_token":     jwt,
	})
	usageClient := &stubUsageClient{
		authFiles: map[string]abi.HostAuthGetResponse{
			"acc-1": {AuthIndex: "acc-1", JSON: authJSON},
		},
	}
	gotID := ReadAuthIdentity(usageClient, "acc-1")
	if len(gotID.TokenFP) != 16 || gotID.AccountID != "acct-jwt" || gotID.PlanType != "plus" {
		t.Fatalf("unexpected ReadAuthIdentity result: %+v", gotID)
	}

	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	s := NewScheduler(DefaultConfig(), stubHostAuthClient{}, nil, nil)
	s.now = func() time.Time { return now }

	curID := AuthIdentity{TokenFP: "fp-1", AccountID: "acct-1", PlanType: "plus"}
	s.identityFn = func(authIndex string) AuthIdentity {
		// Calling s.Status() confirms s.mu is not held during identityFn.
		_ = s.Status()
		return curID
	}

	// Verify RecordAuthRevoked and 401 recordUsageResult also invoke identityFn outside s.mu.
	s.RecordAuthRevoked("acc-lock", "token_revoked")
	s.recordUsageResult("acc-lock-2", nil, &UsageHTTPError{StatusCode: http.StatusUnauthorized, Body: "token_revoked"}, now, time.Minute, false)

	cd5h := now.Add(-1 * time.Hour)
	cdWeekly := now.Add(-2 * time.Hour)
	s.states["acc-1"] = &accountScheduleState{
		hasQuota:           true,
		last5hWarmupAt:     cd5h,
		lastWeeklyWarmupAt: cdWeekly,
		lastTokenFP:        "fp-1",
		lastAccountID:      "acct-1",
		lastPlanType:       "plus",
		lastModTime:        "2026-12-16T08:00:00Z",
		authRevoked:        true,
		revokedTokenFP:     "fp-1",
		pausedReason:       pauseReasonTokenRevoked,
		rateLimitUntil:     now.Add(2 * time.Hour),
		backoffUntil:       now.Add(10 * time.Minute),
	}

	// TokenFP-only change clears revocation/rateLimit/backoff/pause but preserves hard cooldowns.
	curID.TokenFP = "fp-2"
	if !s.syncAuthIdentity("acc-1", "2026-12-16T08:00:00Z") {
		t.Fatal("expected forceFetch=true on TokenFP change")
	}
	st := s.states["acc-1"]
	if st.authRevoked || st.pausedReason != "" || !st.rateLimitUntil.IsZero() || !st.backoffUntil.IsZero() {
		t.Fatalf("expected transient/revoked flags cleared on TokenFP change, got %+v", st)
	}
	if !st.last5hWarmupAt.Equal(cd5h) || !st.lastWeeklyWarmupAt.Equal(cdWeekly) {
		t.Fatalf("expected hard cooldowns preserved on TokenFP-only change, got 5h=%v weekly=%v", st.last5hWarmupAt, st.lastWeeklyWarmupAt)
	}

	// AccountID change (with updated modtime) clears hard cooldowns as well.
	curID.AccountID = "acct-2"
	if !s.syncAuthIdentity("acc-1", "2026-12-16T08:01:00Z") {
		t.Fatal("expected forceFetch=true on AccountID change")
	}
	if st.hasQuota || !st.last5hWarmupAt.IsZero() || !st.lastWeeklyWarmupAt.IsZero() {
		t.Fatalf("expected full reset on AccountID change, got %+v", st)
	}

	// PlanType change (with updated modtime) clears hard cooldowns as well.
	st.hasQuota = true
	st.last5hWarmupAt = cd5h
	st.lastWeeklyWarmupAt = cdWeekly
	curID.PlanType = "pro"
	if !s.syncAuthIdentity("acc-1", "2026-12-16T08:02:00Z") {
		t.Fatal("expected forceFetch=true on PlanType change")
	}
	if st.hasQuota || !st.last5hWarmupAt.IsZero() || !st.lastWeeklyWarmupAt.IsZero() {
		t.Fatalf("expected full reset on PlanType change, got %+v", st)
	}

	// ModTime-only change clears notOAuth and forces refresh.
	st.notOAuth = true
	if !s.syncAuthIdentity("acc-1", "2026-12-16T08:05:00Z") {
		t.Fatal("expected forceFetch=true on ModTime change")
	}
	if st.notOAuth {
		t.Fatal("expected notOAuth cleared on ModTime change")
	}

	// Revoked state with lastTokenFP set and empty revokedTokenFP must not treat the same token as rotated.
	st.authRevoked = true
	st.revokedTokenFP = ""
	st.lastTokenFP = curID.TokenFP
	if s.syncAuthIdentity("acc-1", "2026-12-16T08:05:00Z") {
		t.Fatal("expected forceFetch=false when token matches lastTokenFP")
	}
	if !st.authRevoked {
		t.Fatal("expected authRevoked preserved when token matches lastTokenFP")
	}
}

func TestSchedulerDisabledTransitionAndPruneRemoved(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	files := []abi.HostAuthFileEntry{
		{AuthIndex: "acc-1", Provider: "codex", Disabled: true},
		{AuthIndex: "acc-rev", Provider: "codex", Disabled: true},
	}
	host := &dynamicStubHostAuthClient{
		listFn: func() ([]abi.HostAuthFileEntry, error) { return files, nil },
	}
	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true
	cfg.AutoWarmupJitterSeconds = 0

	fetched := map[string]int{}
	s := NewScheduler(cfg, host, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		return TriggerResponse{OK: true, StatusCode: http.StatusOK}
	})
	s.now = func() time.Time { return now }
	s.stagger = 0
	s.identityFn = func(authIndex string) AuthIdentity {
		if authIndex == "acc-rev" {
			return AuthIdentity{TokenFP: "fp-rev"}
		}
		return AuthIdentity{TokenFP: "fp-1"}
	}
	s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		fetched[authIndex]++
		return &WhamUsageSnapshot{
			Allowed: true,
			PrimaryWindow: &WhamWindow{
				UsedPercent:        5,
				LimitWindowSeconds: 18000,
				ResetAfterSeconds:  10000,
				ResetAt:            now.Add(3 * time.Hour).Unix(),
			},
		}, nil
	}
	s.states["acc-1"] = &accountScheduleState{
		hasQuota:         true,
		lastCheckedAt:    now,
		backoffUntil:     now.Add(30 * time.Minute),
		rateLimitUntil:   now.Add(2 * time.Hour),
		cycleRetryCount:  2,
		nextAutoWarmupAt: now.Add(2 * time.Hour),
	}
	s.states["acc-rev"] = &accountScheduleState{
		authRevoked:    true,
		revokedTokenFP: "fp-rev",
		lastTokenFP:    "fp-rev",
		pausedReason:   pauseReasonTokenRevoked,
	}

	// Pass 1: disabled -> zero wham/usage calls, lastDisabled recorded, nextAutoWarmupAt cleared.
	s.RunOnce(context.Background())
	if len(fetched) != 0 {
		t.Fatalf("disabled accounts must not be polled, got %+v", fetched)
	}
	if !s.states["acc-1"].lastDisabled || !s.states["acc-1"].nextAutoWarmupAt.IsZero() {
		t.Fatalf("expected lastDisabled=true and empty nextAutoWarmupAt, got %+v", s.states["acc-1"])
	}

	// Pass 2: re-enabled -> acc-1 clears stale backoff/rateLimit and polls immediately; acc-rev stays revoked (same token).
	files[0].Disabled = false
	files[1].Disabled = false
	s.RunOnce(context.Background())
	if fetched["acc-1"] != 1 {
		t.Fatalf("expected acc-1 polled immediately after re-enable, got %+v", fetched)
	}
	if fetched["acc-rev"] != 0 || !s.states["acc-rev"].authRevoked {
		t.Fatalf("expected acc-rev to remain revoked without token change, fetched=%+v state=%+v", fetched, s.states["acc-rev"])
	}

	// PruneRemoved deletes absent entries while preserving refreshing ones.
	s.states["acc-inflight"] = &accountScheduleState{hasQuota: true}
	s.refreshing["acc-inflight"] = true
	s.PruneRemoved([]abi.HostAuthFileEntry{{AuthIndex: "acc-rev", Provider: "codex"}})
	if _, ok := s.states["acc-1"]; ok {
		t.Fatal("expected acc-1 pruned")
	}
	if _, ok := s.states["acc-inflight"]; !ok {
		t.Fatal("expected refreshing acc-inflight preserved")
	}
}

func TestSchedulerTransientPauseExpiresAfterFiveHours(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	cfg := DefaultConfig()
	cfg.AutoWarmupEnabled = true
	cfg.AutoWarmupJitterSeconds = 0

	host := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{{AuthIndex: "flaky-exp", Provider: "codex"}},
	}
	var triggers atomic.Int32
	s := NewScheduler(cfg, host, nil, func(authIndex, model, effort, prompt string) TriggerResponse {
		triggers.Add(1)
		return TriggerResponse{OK: true, StatusCode: http.StatusOK}
	})
	s.now = func() time.Time { return now }
	s.stagger = 0
	s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		return &WhamUsageSnapshot{Allowed: true, PrimaryWindow: nil}, nil
	}
	s.states["flaky-exp"] = &accountScheduleState{
		pausedReason:    pauseReasonTransientFailures,
		pausedAt:        now,
		cycleRetryCount: maxTransientCycleFailures,
		backoffUntil:    now.Add(30 * time.Minute),
	}

	now = now.Add(1 * time.Hour)
	s.RunOnce(context.Background())
	if triggers.Load() != 0 {
		t.Fatalf("expected pause to remain active at 1h, got %d triggers", triggers.Load())
	}

	now = now.Add(4 * time.Hour)
	s.RunOnce(context.Background())
	if triggers.Load() != 1 {
		t.Fatalf("expected transient pause to auto-clear at 5h and trigger, got %d triggers", triggers.Load())
	}
	if q := s.QuotaFor("flaky-exp"); q == nil || q.AutoWarmupPaused {
		t.Fatalf("expected pause cleared after 5h recovery, got %+v", q)
	}
}
