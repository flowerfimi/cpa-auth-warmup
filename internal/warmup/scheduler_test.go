package warmup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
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
		}, nil, now, 60*time.Second)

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
		s.tokenFPFn = func(authIndex string) string { return currentFP }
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
		if q == nil || !q.AutoWarmupPaused || q.AutoWarmupPauseReason != pauseReasonTokenRevoked {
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
		if qAfter == nil || qAfter.AutoWarmupPaused {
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
