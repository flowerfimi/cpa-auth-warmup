package warmup

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cpa-auth-warmup/internal/abi"
)

type stubHostAuthClient struct {
	files     []abi.HostAuthFileEntry
	filesErr  error
	models    []abi.HostAuthModelsEntry
	modelsErr error
	resetFn   func(authIndex string) error
}

func (s stubHostAuthClient) ListAuthFiles() ([]abi.HostAuthFileEntry, error) {
	return s.files, s.filesErr
}

func (s stubHostAuthClient) ListAuthModels() ([]abi.HostAuthModelsEntry, error) {
	return s.models, s.modelsErr
}

func (s stubHostAuthClient) ResetCooldown(authIndex string) error {
	if s.resetFn != nil {
		return s.resetFn(authIndex)
	}
	return nil
}

func TestParseConfigYAML(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv(EnvAPIKey, "")
		cfg, err := ParseConfigYAML(nil)
		if err != nil {
			t.Fatalf("ParseConfigYAML(nil) failed: %v", err)
		}
		if cfg.CPABaseURL != DefaultBaseURL || cfg.Endpoint != DefaultEndpoint || cfg.DefaultModel != DefaultModel || cfg.DefaultReasoningEffort != DefaultReasoningEffort || cfg.Prompt != DefaultPrompt || cfg.Instructions != DefaultInstructions() || cfg.UserAgent != DefaultUserAgent || cfg.Originator != DefaultOriginator || cfg.TimeoutSeconds != DefaultTimeoutSeconds || cfg.AutoWarmupJitterSeconds != DefaultAutoWarmupJitterSeconds {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	t.Run("yaml with comments and quotes", func(t *testing.T) {
		raw := []byte(`
# plugin config
cpa_base_url: "http://127.0.0.1:9000/" # trailing slash trimmed
api_key: 'sk-test-123'
endpoint: /v1/chat/completions
default_model: gpt-6-luna
timeout_seconds: 45
`)
		cfg, err := ParseConfigYAML(raw)
		if err != nil {
			t.Fatalf("ParseConfigYAML failed: %v", err)
		}
		if cfg.CPABaseURL != "http://127.0.0.1:9000" {
			t.Fatalf("unexpected CPABaseURL: %q", cfg.CPABaseURL)
		}
		if cfg.APIKey != "sk-test-123" {
			t.Fatalf("unexpected APIKey: %q", cfg.APIKey)
		}
		if cfg.Endpoint != EndpointChatComplete {
			t.Fatalf("unexpected Endpoint: %q", cfg.Endpoint)
		}
		if cfg.TimeoutSeconds != 45 {
			t.Fatalf("unexpected TimeoutSeconds: %d", cfg.TimeoutSeconds)
		}
	})

	t.Run("env api key fallback", func(t *testing.T) {
		t.Setenv(EnvAPIKey, "env-secret-key")
		cfg, err := ParseConfigYAML([]byte("default_model: gpt-6-luna\n"))
		if err != nil {
			t.Fatalf("ParseConfigYAML failed: %v", err)
		}
		if cfg.APIKey != "env-secret-key" {
			t.Fatalf("expected env fallback key, got %q", cfg.APIKey)
		}
	})

	t.Run("register request base64 yaml bytes", func(t *testing.T) {
		rawReq, err := json.Marshal(abi.RegisterRequest{
			ConfigYAML:    []byte("cpa_base_url: http://127.0.0.1:8317\napi_key: sk-live\ndefault_model: gpt-6-luna\n"),
			SchemaVersion: abi.SchemaVersion,
		})
		if err != nil {
			t.Fatalf("marshal abi.RegisterRequest failed: %v", err)
		}
		var regReq abi.RegisterRequest
		if err := json.Unmarshal(rawReq, &regReq); err != nil {
			t.Fatalf("unmarshal abi.RegisterRequest failed: %v", err)
		}
		cfg, err := ParseConfigYAML(regReq.ConfigYAML)
		if err != nil {
			t.Fatalf("ParseConfigYAML failed: %v", err)
		}
		if cfg.CPABaseURL != "http://127.0.0.1:8317" || cfg.APIKey != "sk-live" || cfg.DefaultModel != "gpt-6-luna" {
			t.Fatalf("unexpected parsed config: %+v", cfg)
		}
	})

	t.Run("cpa plugin store nested yaml block", func(t *testing.T) {
		raw := []byte(`enabled: true
cpa_base_url: http://172.17.0.1:8317
api_key: sk-store-test
endpoint: /v1/responses
default_model: gpt-6-luna
default_reasoning_effort: low
prompt: 你好呀~
auto_warmup_enabled: true
auto_warmup_delay_seconds: 15
store:
  id: cpa-auth-warmup
  version: 0.1.0
  tags:
  - codex
  - warmup
  - quota
  - management
  install:
    type: github-release
`)
		cfg, err := ParseConfigYAML(raw)
		if err != nil {
			t.Fatalf("ParseConfigYAML failed with nested store block: %v", err)
		}
		if cfg.CPABaseURL != "http://172.17.0.1:8317" || cfg.APIKey != "sk-store-test" || !cfg.AutoWarmupEnabled || cfg.AutoWarmupDelaySeconds != 15 || cfg.Prompt != "你好呀~" {
			t.Fatalf("unexpected parsed config: %+v", cfg)
		}
	})

	t.Run("v8 persisted yaml fields", func(t *testing.T) {
		for _, promptYAML := range []string{DefaultPrompt, `"` + DefaultPrompt + `"`} {
			raw := []byte(strings.Join([]string{
				"auto_warmup_enabled: false",
				"auto_warmup_delay_seconds: 60",
				"auto_warmup_jitter_seconds: 0",
				"auto_warmup_scan_minutes: 15",
				"default_reasoning_effort: auto",
				"prompt: " + promptYAML,
			}, "\n") + "\n")
			cfg, err := ParseConfigYAML(raw)
			if err != nil {
				t.Fatalf("ParseConfigYAML failed for prompt %s: %v", promptYAML, err)
			}
			if cfg.AutoWarmupEnabled {
				t.Fatal("expected AutoWarmupEnabled=false, got true")
			}
			if cfg.AutoWarmupDelaySeconds != 60 || cfg.AutoWarmupJitterSeconds != 0 || cfg.AutoWarmupScanMinutes != 15 {
				t.Fatalf("unexpected auto warmup timing: delay=%d jitter=%d scan=%d", cfg.AutoWarmupDelaySeconds, cfg.AutoWarmupJitterSeconds, cfg.AutoWarmupScanMinutes)
			}
			if cfg.DefaultReasoningEffort != "auto" {
				t.Fatalf("expected DefaultReasoningEffort=auto, got %q", cfg.DefaultReasoningEffort)
			}
			if cfg.Prompt != DefaultPrompt {
				t.Fatalf("expected Prompt=%q, got %q", DefaultPrompt, cfg.Prompt)
			}
		}
	})

	t.Run("invalid endpoint", func(t *testing.T) {
		if _, err := ParseConfigYAML([]byte("endpoint: /v1/unknown\n")); err == nil {
			t.Fatal("expected error for unsupported endpoint")
		}
	})

	t.Run("invalid timeout", func(t *testing.T) {
		if _, err := ParseConfigYAML([]byte("timeout_seconds: abc\n")); err == nil {
			t.Fatal("expected error for invalid timeout_seconds")
		}
	})
}

func TestRegisterManagement(t *testing.T) {
	h := NewHandler(DefaultConfig(), NewNonceStore(), stubHostAuthClient{})
	reg := h.RegisterManagement()

	if len(reg.Routes) != 3 {
		t.Fatalf("expected 3 routes, got %d", len(reg.Routes))
	}
	if reg.Routes[0].Method != http.MethodGet || reg.Routes[0].Path != "/plugins/cpa-auth-warmup/auths" {
		t.Fatalf("unexpected route[0]: %+v", reg.Routes[0])
	}
	if reg.Routes[1].Method != http.MethodPost || reg.Routes[1].Path != "/plugins/cpa-auth-warmup/trigger" {
		t.Fatalf("unexpected route[1]: %+v", reg.Routes[1])
	}
	if reg.Routes[2].Method != http.MethodPost || reg.Routes[2].Path != "/plugins/cpa-auth-warmup/auto-warmup" {
		t.Fatalf("unexpected route[2]: %+v", reg.Routes[2])
	}
	if len(reg.Resources) != 1 || reg.Resources[0].Path != "/index.html" {
		t.Fatalf("unexpected resources: %+v", reg.Resources)
	}
}

func TestHandleResourceUI(t *testing.T) {
	h := NewHandler(DefaultConfig(), NewNonceStore(), stubHostAuthClient{})
	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/resource/plugins/cpa-auth-warmup/index.html",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if ct := resp.Headers.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("expected text/html content-type, got %q", ct)
	}
	body := string(resp.Body)
	if !strings.Contains(body, "cpa-auth-warmup") {
		t.Fatal("expected embedded index.html to contain cpa-auth-warmup")
	}
	if !strings.Contains(body, "/v8/management/config/plugins/configs/cpa-auth-warmup") {
		t.Fatal("expected embedded index.html to contain v8 plugin config endpoint")
	}
	if strings.Contains(body, "/v0/management/plugins/cpa-auth-warmup/config") {
		t.Fatal("expected embedded index.html not to contain legacy v0 plugin config endpoint")
	}
	for _, marker := range []string{"force=1", "未发送（本地拦截）", "立即巡检", "status-note-box", "账号已禁用", "开启自动预热风险提示", "risk-modal"} {
		if !strings.Contains(body, marker) {
			t.Fatalf("expected embedded index.html to contain marker %q", marker)
		}
	}
}

func TestHandleListAuths(t *testing.T) {
	host := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{
				ID:        "id-1",
				AuthIndex: "idx-1",
				Name:      "codex-a.json",
				Provider:  "codex",
				Email:     "a@example.com",
				Status:    "active",
				Disabled:  false,
			},
			{
				ID:       "id-2",
				Name:     "",
				Label:    "fallback-label",
				Type:     "codex",
				Disabled: true,
			},
			{
				ID:        "plugin-data/mistral-bridge/state.json",
				AuthIndex: "idx-mistral-state",
				Name:      "plugin-data/mistral-bridge/state.json",
				Provider:  "unknown",
				Type:      "unknown",
			},
			{
				ID:        "telemetry/snapshot.json",
				AuthIndex: "idx-telemetry",
				Name:      "telemetry/snapshot.json",
				Provider:  "unknown",
			},
			{
				ID:        "mistral-1",
				AuthIndex: "idx-mistral",
				Name:      "mistral-account.json",
				Provider:  "mistral",
			},
			{
				ID:          "codex:apikey:11f040da0b71",
				AuthIndex:   "idx-codex-apikey-full",
				Name:        "codex:apikey:11f040da0b71",
				Provider:    "codex",
				Type:        "codex",
				AccountType: "api_key",
				Source:      "config",
				RuntimeOnly: true,
			},
			{
				ID:        "codex-runtime-only",
				AuthIndex: "idx-codex-runtime",
				Name:      "codex-runtime-only",
				Provider:  "codex",
				RuntimeOnly: true,
			},
			{
				ID:       "codex-config-source",
				AuthIndex: "idx-codex-config",
				Name:     "codex-config-source",
				Provider: "codex",
				Source:   "config",
			},
			{
				ID:          "codex-file-apikey.json",
				AuthIndex:   "idx-codex-file-apikey",
				Name:        "codex-file-apikey.json",
				Provider:    "codex",
				AccountType: "api_key",
			},
			{
				ID:        "codex:apikey:legacy-stub",
				AuthIndex: "idx-codex-apikey-prefix",
				Name:      "codex:apikey:legacy-stub",
				Provider:  "codex",
			},
		},
		models: []abi.HostAuthModelsEntry{
			{
				ID:        "id-1",
				AuthIndex: "idx-1",
				Models:    []string{"gpt-6-luna", "gpt-5.4", "gpt-6-luna"},
			},
		},
	}

	h := NewHandler(DefaultConfig(), NewNonceStore(), host)
	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(resp.Body))
	}

	var parsed AuthsResponse
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		t.Fatalf("unmarshal response failed: %v", err)
	}
	if parsed.DefaultModel != DefaultModel {
		t.Fatalf("expected default_model=%q, got %q", DefaultModel, parsed.DefaultModel)
	}
	if parsed.DefaultReasoningEffort != DefaultReasoningEffort {
		t.Fatalf("expected default_reasoning_effort=%q, got %q", DefaultReasoningEffort, parsed.DefaultReasoningEffort)
	}
	if parsed.Prompt != DefaultPrompt {
		t.Fatalf("expected prompt=%q, got %q", DefaultPrompt, parsed.Prompt)
	}
	if len(parsed.Auths) != 2 {
		t.Fatalf("expected 2 auths, got %d", len(parsed.Auths))
	}
	if parsed.Auths[0].AuthIndex != "idx-1" || len(parsed.Auths[0].Models) != 2 {
		t.Fatalf("unexpected auth[0]: %+v", parsed.Auths[0])
	}
	if parsed.Auths[1].AuthIndex != "id-2" || parsed.Auths[1].Name != "fallback-label" || parsed.Auths[1].Provider != "codex" || parsed.Auths[1].Status != "disabled" || parsed.Auths[1].Models == nil {
		t.Fatalf("unexpected auth[1]: %+v", parsed.Auths[1])
	}

	// Host error case.
	errHandler := NewHandler(DefaultConfig(), NewNonceStore(), stubHostAuthClient{filesErr: errors.New("boom")})
	errResp := errHandler.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
	})
	if errResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on host error, got %d", errResp.StatusCode)
	}
}

func TestHandleTriggerResponsesLoopbackAndInterceptor(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)

	var upstreamReceivedHeaders http.Header
	var upstreamReceivedBody []byte
	var upstreamCalls int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != EndpointResponses {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		rawBody, _ := io.ReadAll(r.Body)

		// Simulate CPA's credential selection + request.intercept_after loop:
		// candidate 1 ("auth-1") should be terminated with scope=credential without hitting upstream,
		// candidate 2 ("auth-2") should match, consume nonce, and strip warmup headers.
		headers := r.Header.Clone()
		for _, candidate := range []string{"auth-1", "auth-2"} {
			icResp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
				Headers: headers.Clone(),
				Metadata: map[string]any{
					"selected_auth_index": candidate,
				},
			})
			if icResp.Terminate {
				if icResp.TerminateScope != "credential" {
					t.Errorf("expected TerminateScope=credential for %s, got %q", candidate, icResp.TerminateScope)
				}
				continue
			}
			for _, hName := range icResp.ClearHeaders {
				headers.Del(hName)
			}
			upstreamCalls++
			upstreamReceivedHeaders = headers
			upstreamReceivedBody = rawBody
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"你好！\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":\"你好！有什么可以帮你的？\"}]}]}}\n\n"))
			return
		}
		http.Error(w, "no candidate matched", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	cfg.APIKey = "test-cpa-key"

	h := NewHandler(cfg, store, stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{AuthIndex: "auth-1", Provider: "codex"},
			{AuthIndex: "auth-2", Provider: "codex"},
		},
	})
	h.SetHTTPClient(server.Client())

	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-2","model":""}`),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d: %s", resp.StatusCode, string(resp.Body))
	}

	var out TriggerResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("unmarshal TriggerResponse failed: %v", err)
	}
	if !out.OK || out.StatusCode != http.StatusOK {
		t.Fatalf("expected ok=true status=200, got %+v", out)
	}
	if out.Model != DefaultModel || out.AuthIndex != "auth-2" {
		t.Fatalf("unexpected model/auth_index: %+v", out)
	}
	if out.ReplyPreview != "你好！有什么可以帮你的？" {
		t.Fatalf("unexpected reply_preview: %q", out.ReplyPreview)
	}
	if upstreamCalls != 1 {
		t.Fatalf("expected exactly 1 upstream call, got %d", upstreamCalls)
	}
	if upstreamReceivedHeaders.Get(HeaderWarmupAuthIndex) != "" || upstreamReceivedHeaders.Get(HeaderWarmupNonce) != "" {
		t.Fatalf("internal warmup headers must be stripped before upstream, got %+v", upstreamReceivedHeaders)
	}
	if upstreamReceivedHeaders.Get("Authorization") != "Bearer test-cpa-key" {
		t.Fatalf("expected Authorization header, got %q", upstreamReceivedHeaders.Get("Authorization"))
	}
	if upstreamReceivedHeaders.Get("User-Agent") != DefaultUserAgent {
		t.Fatalf("expected User-Agent=%q, got %q", DefaultUserAgent, upstreamReceivedHeaders.Get("User-Agent"))
	}
	if upstreamReceivedHeaders.Get("Originator") != DefaultOriginator {
		t.Fatalf("expected Originator=%q, got %q", DefaultOriginator, upstreamReceivedHeaders.Get("Originator"))
	}
	if upstreamReceivedHeaders.Get("Accept") != "text/event-stream" {
		t.Fatalf("expected Accept=text/event-stream, got %q", upstreamReceivedHeaders.Get("Accept"))
	}
	sessionID := upstreamReceivedHeaders.Get("Session-Id")
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidRe.MatchString(sessionID) {
		t.Fatalf("expected valid UUIDv4 Session-Id header, got %q", sessionID)
	}

	var sentPayload map[string]any
	if err := json.Unmarshal(upstreamReceivedBody, &sentPayload); err != nil {
		t.Fatalf("unmarshal sent payload failed: %v", err)
	}
	if sentPayload["model"] != DefaultModel || sentPayload["stream"] != true || sentPayload["store"] != false {
		t.Fatalf("unexpected /v1/responses payload: %+v", sentPayload)
	}
	if instr, ok := sentPayload["instructions"].(string); !ok || strings.TrimSpace(instr) == "" {
		t.Fatalf("expected non-empty Codex instructions, got %#v", sentPayload["instructions"])
	}
	inputArr, ok := sentPayload["input"].([]any)
	if !ok || len(inputArr) != 1 {
		t.Fatalf("expected structured input array, got %#v", sentPayload["input"])
	}
	msgObj, _ := inputArr[0].(map[string]any)
	contentArr, _ := msgObj["content"].([]any)
	firstPart, _ := contentArr[0].(map[string]any)
	sentPrompt, _ := firstPart["text"].(string)
	if out.Prompt == "" || out.Prompt != sentPrompt {
		t.Fatalf("expected TriggerResponse.Prompt=%q to match sent input text %q", out.Prompt, sentPrompt)
	}
	if sentPayload["tool_choice"] != "auto" || sentPayload["parallel_tool_calls"] != true {
		t.Fatalf("expected tool_choice=auto and parallel_tool_calls=true, got %+v", sentPayload)
	}
	if tools, ok := sentPayload["tools"].([]any); !ok || len(tools) == 0 {
		t.Fatalf("expected Codex tools declaration, got %#v", sentPayload["tools"])
	}
	if inc, ok := sentPayload["include"].([]any); !ok || len(inc) != 1 || inc[0] != "reasoning.encrypted_content" {
		t.Fatalf("expected include=[reasoning.encrypted_content], got %#v", sentPayload["include"])
	}
	if textObj, ok := sentPayload["text"].(map[string]any); !ok || textObj["verbosity"] != "low" {
		t.Fatalf("expected text.verbosity=low, got %#v", sentPayload["text"])
	}
	if sentPayload["prompt_cache_key"] != sessionID {
		t.Fatalf("expected prompt_cache_key=%q to match Session-Id, got %#v", sessionID, sentPayload["prompt_cache_key"])
	}
	if _, hasTier := sentPayload["service_tier"]; hasTier {
		t.Fatalf("expected service_tier omitted, got %#v", sentPayload["service_tier"])
	}
	reasoning, ok := sentPayload["reasoning"].(map[string]any)
	if !ok || reasoning["effort"] != DefaultReasoningEffort || reasoning["summary"] != "auto" {
		t.Fatalf("expected default reasoning={effort:%q, summary:auto}, got %+v", DefaultReasoningEffort, sentPayload["reasoning"])
	}
	if store.Len() != 0 {
		t.Fatalf("expected 0 nonces left in store, got %d", store.Len())
	}
}

func TestHandleTriggerUniqueSessionIDAndSSEDeltaPreview(t *testing.T) {
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	var seenHeaders []string
	var seenCacheKeys []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = append(seenHeaders, r.Header.Get("Session-Id"))
		var p map[string]any
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode failed: %v", err)
		}
		if key, ok := p["prompt_cache_key"].(string); ok {
			seenCacheKeys = append(seenCacheKeys, key)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"哈喽\"}\n\nevent: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"，一切正常！\"}\n\ndata: [DONE]\n\n"))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
		files: []abi.HostAuthFileEntry{{AuthIndex: "auth-1", Provider: "codex"}},
	})
	h.SetHTTPClient(server.Client())

	for i := 0; i < 2; i++ {
		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-1"}`),
		})
		var out TriggerResponse
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if !out.OK || out.ReplyPreview != "哈喽，一切正常！" {
			t.Fatalf("run %d unexpected response: %+v", i, out)
		}
	}

	if len(seenHeaders) != 2 || len(seenCacheKeys) != 2 {
		t.Fatalf("expected 2 requests, got headers=%v keys=%v", seenHeaders, seenCacheKeys)
	}
	for i := 0; i < 2; i++ {
		if !uuidRe.MatchString(seenHeaders[i]) {
			t.Fatalf("run %d invalid Session-Id UUIDv4: %q", i, seenHeaders[i])
		}
		if seenHeaders[i] != seenCacheKeys[i] {
			t.Fatalf("run %d Session-Id %q != prompt_cache_key %q", i, seenHeaders[i], seenCacheKeys[i])
		}
	}
	if seenHeaders[0] == seenHeaders[1] {
		t.Fatalf("expected distinct Session-Id per trigger, both were %q", seenHeaders[0])
	}
}

func TestHandleTriggerReasoningEffortOptions(t *testing.T) {
	t.Run("responses custom and auto", func(t *testing.T) {
		var payloads []map[string]any
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p map[string]any
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Errorf("decode failed: %v", err)
			}
			payloads = append(payloads, p)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"output_text":"ok"}`))
		}))
		defer server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "a1", Provider: "codex"}},
		})
		h.SetHTTPClient(server.Client())

		cases := []struct {
			body           string
			expectedEffort string
			expectPresent  bool
		}{
			{`{"auth_index":"a1"}`, "low", true},
			{`{"auth_index":"a1","reasoning_effort":"high"}`, "high", true},
			{`{"auth_index":"a1","reasoning_effort":"auto"}`, "", false},
			{`{"auth_index":"a1","reasoning_effort":"default"}`, "", false},
		}

		for i, tc := range cases {
			resp := h.HandleManagement(abi.ManagementRequest{
				Method: http.MethodPost,
				Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
				Body:   []byte(tc.body),
			})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("case %d: expected 200, got %d", i, resp.StatusCode)
			}
			p := payloads[i]
			rawReasoning, exists := p["reasoning"]
			if tc.expectPresent {
				m, ok := rawReasoning.(map[string]any)
				if !exists || !ok || m["effort"] != tc.expectedEffort {
					t.Fatalf("case %d: expected reasoning.effort=%q, got %#v", i, tc.expectedEffort, rawReasoning)
				}
			} else if exists {
				t.Fatalf("case %d: expected reasoning omitted, got %#v", i, rawReasoning)
			}
		}
	})

	t.Run("chat completions default and auto", func(t *testing.T) {
		var payloads []map[string]any
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p map[string]any
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Errorf("decode failed: %v", err)
			}
			payloads = append(payloads, p)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
		}))
		defer server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		cfg.Endpoint = EndpointChatComplete
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "a1", Provider: "codex"}},
		})
		h.SetHTTPClient(server.Client())

		h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"a1"}`),
		})
		h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"a1","reasoning_effort":"auto"}`),
		})

		if len(payloads) != 2 {
			t.Fatalf("expected 2 payloads, got %d", len(payloads))
		}
		if payloads[0]["reasoning_effort"] != "low" {
			t.Fatalf("expected default reasoning_effort=low, got %#v", payloads[0]["reasoning_effort"])
		}
		if _, exists := payloads[1]["reasoning_effort"]; exists {
			t.Fatalf("expected reasoning_effort omitted for auto, got %#v", payloads[1]["reasoning_effort"])
		}
	})

	t.Run("custom prompt and fallback", func(t *testing.T) {
		var inputs []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p struct {
				Input []struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"input"`
			}
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Errorf("decode failed: %v", err)
			}
			if len(p.Input) > 0 && len(p.Input[0].Content) > 0 {
				inputs = append(inputs, p.Input[0].Content[0].Text)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output_text\":\"ok\"}}\n\n"))
		}))
		defer server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "a1", Provider: "codex"}},
		})
		h.SetHTTPClient(server.Client())

		h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"a1","prompt":"hello custom"}`),
		})
		h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"a1","prompt":"   "}`),
		})

		if len(inputs) != 2 || inputs[0] != "hello custom" {
			t.Fatalf("expected first input 'hello custom', got %v", inputs)
		}
		validFallback := false
		for _, cand := range splitPromptCandidates(DefaultPrompt) {
			if inputs[1] == cand {
				validFallback = true
				break
			}
		}
		if !validFallback {
			t.Fatalf("expected fallback input from DefaultPrompt candidates, got %q", inputs[1])
		}
	})
}

func TestHandleTriggerChatCompletions(t *testing.T) {
	store := NewNonceStore()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != EndpointChatComplete {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		var payload struct {
			Model    string `json:"model"`
			Stream   bool   `json:"stream"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload failed: %v", err)
		}
		validPrompt := false
		for _, cand := range splitPromptCandidates(DefaultPrompt) {
			if len(payload.Messages) == 1 && payload.Messages[0].Content == cand {
				validPrompt = true
				break
			}
		}
		if payload.Model != "gpt-5.4" || payload.Stream || !validPrompt {
			t.Errorf("unexpected chat payload: %+v", payload)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"嗨，我在呢~"}}]}`))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	cfg.Endpoint = EndpointChatComplete

	h := NewHandler(cfg, store, stubHostAuthClient{
		files: []abi.HostAuthFileEntry{{AuthIndex: "auth-9", Provider: "codex"}},
	})
	h.SetHTTPClient(server.Client())

	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-9","model":"gpt-5.4"}`),
	})
	var out TriggerResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !out.OK || out.ReplyPreview != "嗨，我在呢~" {
		t.Fatalf("unexpected trigger result: %+v", out)
	}
	if store.Len() != 0 {
		t.Fatalf("expected nonce cleanup after completion, got %d", store.Len())
	}
}

func TestHandleTriggerUpstreamErrorAndNonceCleanup(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ic.HandleAfterAuth(abi.RequestInterceptRequest{
			RequestID: "req-skip",
			Headers:   r.Header.Clone(),
			Metadata:  map[string]any{"selected_auth_index": "auth-other"},
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"target auth_index not reached"}}`))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	h := NewHandler(cfg, store, stubHostAuthClient{
		files: []abi.HostAuthFileEntry{{AuthIndex: "auth-missing", Provider: "codex"}},
	})
	h.SetHTTPClient(server.Client())

	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-missing","model":"gpt-6-luna"}`),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected management status 200 with structured failure payload, got %d", resp.StatusCode)
	}
	var out TriggerResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if out.OK || out.StatusCode != http.StatusServiceUnavailable || out.ErrorCode != ErrCodeTargetNotReached || out.Intercepted || out.ErrorHint == "" {
		t.Fatalf("unexpected failure payload: %+v", out)
	}
	if !strings.Contains(out.ErrorDetail, "target auth_index not reached") {
		t.Fatalf("expected raw body in ErrorDetail, got %q", out.ErrorDetail)
	}
	if store.Len() != 0 {
		t.Fatalf("nonce must be deleted even on upstream failure, got %d", store.Len())
	}
}

func TestHandleTriggerValidationAndNotFound(t *testing.T) {
	h := NewHandler(DefaultConfig(), NewNonceStore(), stubHostAuthClient{})

	badJSON := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{invalid`),
	})
	if badJSON.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", badJSON.StatusCode)
	}
	var badOut TriggerResponse
	_ = json.Unmarshal(badJSON.Body, &badOut)
	if badOut.ErrorCode != ErrCodeInvalidRequest {
		t.Fatalf("expected invalid_request for invalid JSON, got %+v", badOut)
	}

	emptyAuth := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"   "}`),
	})
	if emptyAuth.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty auth_index, got %d", emptyAuth.StatusCode)
	}
	var emptyOut TriggerResponse
	_ = json.Unmarshal(emptyAuth.Body, &emptyOut)
	if emptyOut.ErrorCode != ErrCodeInvalidRequest {
		t.Fatalf("expected invalid_request for empty auth_index, got %+v", emptyOut)
	}

	notFound := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auth-warmup/unknown",
	})
	if notFound.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", notFound.StatusCode)
	}
}

func TestHandleTriggerUnavailableAndDisabledAuth(t *testing.T) {
	futureRetry := time.Now().Add(2 * time.Hour).Truncate(time.Minute)
	futureRetryStr := futureRetry.Format(time.RFC3339)
	expectedShort := futureRetry.Format("01-02 15:04")

	host := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{
				AuthIndex:      "auth-cooldown",
				Name:           "codex-cool.json",
				Provider:       "codex",
				Status:         "error",
				Unavailable:    true,
				NextRetryAfter: futureRetryStr,
				StatusMessage:  "usage_limit_reached",
			},
			{
				AuthIndex: "auth-disabled",
				Name:      "codex-off.json",
				Provider:  "codex",
				Disabled:  true,
			},
		},
	}

	h := NewHandler(DefaultConfig(), NewNonceStore(), host)

	// Cooldown/unavailable target returns clear reason + next_retry_after without loopback.
	coolResp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-cooldown","model":"gpt-6-luna"}`),
	})
	if coolResp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", coolResp.StatusCode)
	}
	var coolOut TriggerResponse
	if err := json.Unmarshal(coolResp.Body, &coolOut); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if coolOut.OK || coolOut.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected ok=false status=503, got %+v", coolOut)
	}
	if coolOut.ErrorCode != ErrCodeUsageLimitReached || !coolOut.Intercepted || coolOut.ErrorHint == "" {
		t.Fatalf("expected intercepted usage_limit_reached diagnostic with hint, got %+v", coolOut)
	}
	if !strings.Contains(coolOut.Error, expectedShort) || !strings.Contains(coolOut.Error, "限额") {
		t.Fatalf("expected Chinese quota-exhausted summary containing %q, got %q", expectedShort, coolOut.Error)
	}
	if !strings.Contains(coolOut.ErrorDetail, "usage_limit_reached") {
		t.Fatalf("expected status_message preserved in ErrorDetail, got %q", coolOut.ErrorDetail)
	}

	// Disabled target returns clear conflict error without loopback.
	disResp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-disabled","model":"gpt-6-luna"}`),
	})
	var disOut TriggerResponse
	if err := json.Unmarshal(disResp.Body, &disOut); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if disOut.OK || disOut.StatusCode != http.StatusConflict || disOut.ErrorCode != ErrCodeAuthDisabled || !disOut.Intercepted || disOut.ErrorHint == "" {
		t.Fatalf("expected intercepted disabled conflict diagnostic, got %+v", disOut)
	}
	if !strings.Contains(disOut.Error, "禁用") || !strings.Contains(disOut.ErrorDetail, "auth-disabled") {
		t.Fatalf("unexpected disabled summary/detail: %+v", disOut)
	}
}

func TestHandleTriggerFailoverBlockedSummarizesUpstreamReason(t *testing.T) {
	// Initially active; after upstream 429 + 502 failover-block, CPA updates StatusMessage with raw JSON.
	calls := 0
	dynamicHost := &dynamicStubHostAuthClient{
		listFn: func() ([]abi.HostAuthFileEntry, error) {
			calls++
			if calls == 1 {
				return []abi.HostAuthFileEntry{
					{AuthIndex: "auth-1", Name: "c1.json", Provider: "codex", Status: "active"},
				}, nil
			}
			return []abi.HostAuthFileEntry{
				{
					AuthIndex:      "auth-1",
					Name:           "c1.json",
					Provider:       "codex",
					Status:         "error",
					Unavailable:    true,
					NextRetryAfter: "2026-12-16T05:09:12+08:00",
					StatusMessage:  `{"error":{"type":"usage_limit_reached","message":"The usage limit has been reached"}}`,
				},
			}, nil
		},
	}

	store := NewNonceStore()
	ic := NewInterceptor(store)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ic.HandleAfterAuth(abi.RequestInterceptRequest{
			RequestID: "req-fb",
			Headers:   r.Header.Clone(),
			Metadata:  map[string]any{"selected_auth_index": "auth-1"},
		})
		ic.HandleAfterAuth(abi.RequestInterceptRequest{
			RequestID: "req-fb",
			Metadata:  map[string]any{"selected_auth_index": "auth-2"},
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream failed (failover blocked)"}}`))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	h := NewHandler(cfg, store, dynamicHost)
	h.SetHTTPClient(server.Client())

	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-1","model":"gpt-6-luna"}`),
	})
	var out TriggerResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if out.OK || out.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected ok=false status=502, got %+v", out)
	}
	if out.ErrorCode != ErrCodeUsageLimitReached || out.Intercepted || out.ErrorHint == "" {
		t.Fatalf("expected usage_limit_reached diagnostic with hint, got %+v", out)
	}
	if !strings.Contains(out.Error, "12-16 05:09") || !strings.Contains(out.Error, "限额") {
		t.Fatalf("expected Chinese summary with reset time 12-16 05:09, got %q", out.Error)
	}
	if strings.Contains(out.Error, "{") {
		t.Fatalf("error must not leak raw JSON: %q", out.Error)
	}
	if !strings.Contains(out.ErrorDetail, `"usage_limit_reached"`) {
		t.Fatalf("expected raw upstream JSON preserved in ErrorDetail, got %q", out.ErrorDetail)
	}
}

func TestHandleTriggerLongReplyAndFullErrorDetail(t *testing.T) {
	t.Run("preserves long reply_preview over 180 runes", func(t *testing.T) {
		longReply := strings.Repeat("这是一段较长的回复内容用于验证完整保留。", 20) // 380 runes > 180
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			raw, _ := json.Marshal(map[string]any{
				"type": "response.completed",
				"response": map[string]any{
					"output_text": longReply,
				},
			})
			_, _ = w.Write([]byte("event: response.completed\ndata: " + string(raw) + "\n\n"))
		}))
		defer server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "auth-long", Provider: "codex"}},
		})
		h.SetHTTPClient(server.Client())

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-long","model":"gpt-6-luna"}`),
		})
		var out TriggerResponse
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if !out.OK || out.ReplyPreview != longReply {
			t.Fatalf("expected full long reply (%d runes), got %d runes: %q", len([]rune(longReply)), len([]rune(out.ReplyPreview)), out.ReplyPreview)
		}
	})

	t.Run("preserves full JSON error_detail on 401/429 without 180-char cutoff", func(t *testing.T) {
		longMsg := "Encountered invalidated oauth token for user; " + strings.Repeat("extra detail payload ", 15)
		rawErrJSON, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"type":    "invalid_request_error",
				"code":    "token_revoked",
				"message": longMsg,
			},
		})
		if len(rawErrJSON) <= 250 {
			t.Fatalf("test fixture must exceed 250 chars, got %d", len(rawErrJSON))
		}

		store := NewNonceStore()
		ic := NewInterceptor(store)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ic.HandleAfterAuth(abi.RequestInterceptRequest{
				RequestID: "req-401",
				Headers:   r.Header.Clone(),
				Metadata:  map[string]any{"selected_auth_index": "auth-401"},
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(rawErrJSON)
		}))
		defer server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		h := NewHandler(cfg, store, stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "auth-401", Provider: "codex"}},
		})
		h.SetHTTPClient(server.Client())

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-401","model":"gpt-6-luna"}`),
		})
		var out TriggerResponse
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		if out.OK || out.StatusCode != http.StatusUnauthorized || out.ErrorCode != ErrCodeTokenRevoked || out.ErrorHint == "" {
			t.Fatalf("expected 401 token_revoked failure, got %+v", out)
		}
		if out.ErrorDetail != string(rawErrJSON) {
			t.Fatalf("expected full untruncated ErrorDetail (%d chars), got (%d chars): %q", len(rawErrJSON), len(out.ErrorDetail), out.ErrorDetail)
		}
		if len([]rune(out.Error)) > maxErrorSummaryRunes+1 {
			t.Fatalf("expected concise Error summary <= %d runes, got %d", maxErrorSummaryRunes, len([]rune(out.Error)))
		}
	})
}

type dynamicStubHostAuthClient struct {
	listFn func() ([]abi.HostAuthFileEntry, error)
}

func (d *dynamicStubHostAuthClient) ListAuthFiles() ([]abi.HostAuthFileEntry, error) {
	return d.listFn()
}

func (d *dynamicStubHostAuthClient) ListAuthModels() ([]abi.HostAuthModelsEntry, error) {
	return nil, nil
}

func (d *dynamicStubHostAuthClient) ResetCooldown(authIndex string) error {
	return nil
}

func TestHandleTriggerAuthNotFound(t *testing.T) {
	var loopbackCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loopbackCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"output_text":"ok"}`))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
		files: []abi.HostAuthFileEntry{{AuthIndex: "auth-other", Provider: "codex"}},
	})
	h.SetHTTPClient(server.Client())

	resp := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-gone"}`),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected management 200, got %d", resp.StatusCode)
	}
	var out TriggerResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if out.OK || out.StatusCode != http.StatusNotFound || out.ErrorCode != ErrCodeAuthNotFound || !out.Intercepted || out.ErrorHint == "" {
		t.Fatalf("expected intercepted 404 auth_not_found, got %+v", out)
	}
	if loopbackCalls.Load() != 0 {
		t.Fatalf("expected zero loopback calls for missing auth, got %d", loopbackCalls.Load())
	}

	// If host.auth.list fails, do not falsely report auth_not_found.
	hErr := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{filesErr: errors.New("rpc timeout")})
	hErr.SetHTTPClient(server.Client())
	respErr := hErr.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"auth-gone"}`),
	})
	var outErr TriggerResponse
	if err := json.Unmarshal(respErr.Body, &outErr); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if !outErr.OK || loopbackCalls.Load() != 1 {
		t.Fatalf("expected list failure to proceed without false 404, got %+v calls=%d", outErr, loopbackCalls.Load())
	}
}

func TestHandleTriggerUnavailableLiveProbe(t *testing.T) {
	futureRetry := time.Now().Add(2 * time.Hour).Truncate(time.Minute)
	weeklyReset := time.Now().Add(48 * time.Hour).Truncate(time.Minute)

	newFixture := func(fetcher UsageFetcherFunc) (*Handler, *Scheduler, *atomic.Int32, *atomic.Int32, func()) {
		var resets, loopbacks atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loopbacks.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"output_text":"ok"}`))
		}))
		host := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{
				AuthIndex:      "auth-cool",
				Name:           "cool.json",
				Provider:       "codex",
				Status:         "error",
				Unavailable:    true,
				NextRetryAfter: futureRetry.Format(time.RFC3339),
				StatusMessage:  "rate limited",
			}},
			resetFn: func(authIndex string) error {
				resets.Add(1)
				return nil
			},
		}
		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		h := NewHandler(cfg, NewNonceStore(), host)
		h.SetHTTPClient(server.Client())
		s := NewScheduler(cfg, host, nil, h.Trigger)
		s.usageFetcher = fetcher
		h.SetScheduler(s)
		return h, s, &resets, &loopbacks, func() {
			s.Stop()
			server.Close()
		}
	}

	t.Run("recovered resets cooldown and succeeds", func(t *testing.T) {
		h, _, resets, loopbacks, cleanup := newFixture(func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed: true,
				PrimaryWindow: &WhamWindow{
					UsedPercent:        10,
					LimitWindowSeconds: 18000,
					ResetAfterSeconds:  10000,
					ResetAt:            time.Now().Add(3 * time.Hour).Unix(),
				},
			}, nil
		})
		defer cleanup()

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-cool"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if !out.OK || resets.Load() != 1 || loopbacks.Load() != 1 {
			t.Fatalf("expected reset + loopback success, got %+v resets=%d loopbacks=%d", out, resets.Load(), loopbacks.Load())
		}
	})

	t.Run("weekly exhausted returns 503 usage_limit_weekly", func(t *testing.T) {
		h, s, resets, loopbacks, cleanup := newFixture(func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return &WhamUsageSnapshot{
				Allowed:      false,
				LimitReached: true,
				SecondaryWindow: &WhamWindow{
					UsedPercent:        100,
					LimitWindowSeconds: 604800,
					ResetAfterSeconds:  172800,
					ResetAt:            weeklyReset.Unix(),
				},
			}, nil
		})
		defer cleanup()

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-cool"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if out.OK || out.StatusCode != http.StatusServiceUnavailable || out.ErrorCode != ErrCodeUsageLimitWeekly || !out.Intercepted {
			t.Fatalf("expected 503 usage_limit_weekly intercept, got %+v", out)
		}
		if !strings.Contains(out.Error, weeklyReset.Format("01-02 15:04")) {
			t.Fatalf("expected weekly reset time in summary, got %q", out.Error)
		}
		if q := s.QuotaFor("auth-cool"); q == nil || q.RateLimitUntil != "" {
			t.Fatalf("local intercept must not record RateLimitUntil, got %+v", q)
		}
		if resets.Load() != 0 || loopbacks.Load() != 0 {
			t.Fatalf("expected zero resets/loopbacks, got resets=%d loopbacks=%d", resets.Load(), loopbacks.Load())
		}
	})

	t.Run("token revoked records breaker and returns 401", func(t *testing.T) {
		h, s, _, loopbacks, cleanup := newFixture(func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return nil, &UsageHTTPError{StatusCode: http.StatusUnauthorized, Body: `{"error":{"code":"token_revoked"}}`}
		})
		defer cleanup()

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-cool"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if out.OK || out.StatusCode != http.StatusUnauthorized || out.ErrorCode != ErrCodeTokenRevoked || !out.Intercepted {
			t.Fatalf("expected 401 token_revoked intercept, got %+v", out)
		}
		if q := s.QuotaFor("auth-cool"); q == nil || !q.AuthRevoked {
			t.Fatalf("expected AuthRevoked recorded, got %+v", q)
		}
		if loopbacks.Load() != 0 {
			t.Fatalf("expected zero loopbacks, got %d", loopbacks.Load())
		}
	})

	t.Run("probe network error returns 503 with probe_error in detail", func(t *testing.T) {
		h, _, _, loopbacks, cleanup := newFixture(func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return nil, errors.New("host.http.do failed: dial tcp timeout")
		})
		defer cleanup()

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-cool"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if out.OK || out.StatusCode != http.StatusServiceUnavailable || out.ErrorCode != ErrCodeAuthUnavailable || !out.Intercepted {
			t.Fatalf("expected 503 auth_unavailable intercept, got %+v", out)
		}
		if !strings.Contains(out.ErrorDetail, "dial tcp timeout") {
			t.Fatalf("expected probe_error in ErrorDetail, got %q", out.ErrorDetail)
		}
		if loopbacks.Load() != 0 {
			t.Fatalf("expected zero loopbacks, got %d", loopbacks.Load())
		}
	})

	t.Run("probe error with stale usage_limit_reached does not record rateLimitUntil", func(t *testing.T) {
		host := stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{
				AuthIndex:      "auth-stale-rl",
				Name:           "stale.json",
				Provider:       "codex",
				Status:         "error",
				Unavailable:    true,
				NextRetryAfter: weeklyReset.Format(time.RFC3339),
				StatusMessage:  `{"error":{"type":"usage_limit_reached"}}`,
			}},
		}
		cfg := DefaultConfig()
		h := NewHandler(cfg, NewNonceStore(), host)
		s := NewScheduler(cfg, host, nil, h.Trigger)
		s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
			return nil, errors.New("host.http.do failed: connection refused")
		}
		h.SetScheduler(s)
		defer s.Stop()

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-stale-rl"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if out.OK || out.ErrorCode != ErrCodeUsageLimitReached || !out.Intercepted {
			t.Fatalf("expected intercepted usage_limit_reached, got %+v", out)
		}
		if q := s.QuotaFor("auth-stale-rl"); q != nil && q.RateLimitUntil != "" {
			t.Fatalf("local intercept after probe error must not record RateLimitUntil, got %+v", q)
		}
	})
}

func TestHandleTriggerErrorClassificationMatrix(t *testing.T) {
	futureReset := time.Now().Add(3 * time.Hour).Truncate(time.Second).Unix()
	cases := []struct {
		name            string
		model           string
		status          int
		body            string
		skipCandidates  []string
		matchTarget     bool
		blockFailover   bool
		wantCode        string
		wantSubstr      string
		wantRevoked     bool
		wantRateLimited bool
	}{
		{
			name:        "cpa_api_key_invalid",
			status:      http.StatusUnauthorized,
			body:        `{"error":"invalid api key"}`,
			wantCode:    ErrCodeCPAAPIKeyInvalid,
			wantRevoked: false,
		},
		{
			name:        "token_revoked",
			status:      http.StatusUnauthorized,
			body:        `{"error":{"code":"token_revoked"}}`,
			matchTarget: true,
			wantCode:    ErrCodeTokenRevoked,
			wantRevoked: true,
		},
		{
			name:           "target_not_reached",
			status:         http.StatusServiceUnavailable,
			body:           `{"error":{"message":"target auth_index not reached"}}`,
			skipCandidates: []string{"other-1", "other-2"},
			wantCode:       ErrCodeTargetNotReached,
			wantSubstr:     "2",
		},
		{
			name:       "model_unavailable",
			model:      "gpt-missing",
			status:     http.StatusNotFound,
			body:       `{"error":{"message":"model not found"}}`,
			wantCode:   ErrCodeModelUnavailable,
			wantSubstr: "gpt-missing",
		},
		{
			name:          "failover_blocked",
			status:        http.StatusBadGateway,
			body:          `{"error":{"message":"upstream failed (failover blocked)"}}`,
			matchTarget:   true,
			blockFailover: true,
			wantCode:      ErrCodeFailoverBlocked,
		},
		{
			name:            "direct_429_weekly",
			status:          http.StatusTooManyRequests,
			body:            `{"error":{"type":"usage_limit_reached","limit_window_minutes":10080,"resets_at":` + jsonInt64(futureReset) + `}}`,
			matchTarget:     true,
			wantCode:        ErrCodeUsageLimitWeekly,
			wantRateLimited: true,
		},
		{
			name:            "direct_429_upstream_rate_limit",
			status:          http.StatusTooManyRequests,
			body:            `{"error":{"type":"rate_limit_exceeded","message":"too many requests"}}`,
			matchTarget:     true,
			wantCode:        ErrCodeUpstreamRateLimit,
			wantRateLimited: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewNonceStore()
			ic := NewInterceptor(store)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, c := range tc.skipCandidates {
					ic.HandleAfterAuth(abi.RequestInterceptRequest{
						RequestID: "req-m",
						Headers:   r.Header.Clone(),
						Metadata:  map[string]any{"selected_auth_index": c},
					})
				}
				if tc.matchTarget {
					ic.HandleAfterAuth(abi.RequestInterceptRequest{
						RequestID: "req-m",
						Headers:   r.Header.Clone(),
						Metadata:  map[string]any{"selected_auth_index": "auth-1"},
					})
				}
				if tc.blockFailover {
					ic.HandleAfterAuth(abi.RequestInterceptRequest{
						RequestID: "req-m",
						Metadata:  map[string]any{"selected_auth_index": "auth-fallback"},
					})
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			host := stubHostAuthClient{
				files: []abi.HostAuthFileEntry{{AuthIndex: "auth-1", Provider: "codex"}},
			}
			cfg := DefaultConfig()
			cfg.CPABaseURL = server.URL
			h := NewHandler(cfg, store, host)
			h.SetHTTPClient(server.Client())
			s := NewScheduler(cfg, host, nil, h.Trigger)
			h.SetScheduler(s)
			defer s.Stop()

			reqBody, _ := json.Marshal(TriggerRequest{AuthIndex: "auth-1", Model: tc.model})
			resp := h.HandleManagement(abi.ManagementRequest{
				Method: http.MethodPost,
				Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
				Body:   reqBody,
			})
			var out TriggerResponse
			if err := json.Unmarshal(resp.Body, &out); err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}
			if out.OK || out.StatusCode != tc.status || out.ErrorCode != tc.wantCode || out.ErrorHint == "" {
				t.Fatalf("expected status=%d code=%s with hint, got %+v", tc.status, tc.wantCode, out)
			}
			if tc.wantSubstr != "" && !strings.Contains(out.Error, tc.wantSubstr) {
				t.Fatalf("expected %q in Error %q", tc.wantSubstr, out.Error)
			}
			q := s.QuotaFor("auth-1")
			gotRevoked := q != nil && q.AuthRevoked
			if gotRevoked != tc.wantRevoked {
				t.Fatalf("expected AuthRevoked=%v, got %v (quota=%+v)", tc.wantRevoked, gotRevoked, q)
			}
			gotRL := q != nil && q.RateLimitUntil != ""
			if gotRL != tc.wantRateLimited {
				t.Fatalf("expected RateLimitUntil present=%v, got %v (quota=%+v)", tc.wantRateLimited, gotRL, q)
			}
		})
	}

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(release)
			server.Close()
		}()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		cfg.TimeoutSeconds = 1
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "auth-1", Provider: "codex"}},
		})
		h.SetHTTPClient(&http.Client{Timeout: 25 * time.Millisecond})

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-1"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if out.OK || out.StatusCode != 0 || out.ErrorCode != ErrCodeTimeout || out.ErrorHint == "" {
			t.Fatalf("expected timeout diagnostic, got %+v", out)
		}
	})

	t.Run("loopback_network_error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		closedURL := server.URL
		server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = closedURL
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{
			files: []abi.HostAuthFileEntry{{AuthIndex: "auth-1", Provider: "codex"}},
		})

		resp := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodPost,
			Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
			Body:   []byte(`{"auth_index":"auth-1"}`),
		})
		var out TriggerResponse
		_ = json.Unmarshal(resp.Body, &out)
		if out.OK || out.StatusCode != 0 || out.ErrorCode != ErrCodeLoopbackNetworkErr || out.ErrorHint == "" {
			t.Fatalf("expected loopback_network_error diagnostic, got %+v", out)
		}
	})
}

func jsonInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestHandleListAuthsForceRefreshAndPruneRemoved(t *testing.T) {
	baseNow := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	var nowUnix atomic.Int64
	nowUnix.Store(baseNow.Unix())

	host := stubHostAuthClient{
		files: []abi.HostAuthFileEntry{
			{
				AuthIndex:     "auth-1",
				Name:          "a1.json",
				Provider:      "codex",
				ModTime:       "2026-12-16T09:00:00Z",
				Note:          "primary pool",
				Disabled:      true,
				StatusMessage: `{"error":{"type":"usage_limit_reached","limit_window_minutes":10080}}`,
			},
			{
				AuthIndex: "auth-2",
				Name:      "a2.json",
				Provider:  "codex",
			},
		},
	}

	var fetchCalls atomic.Int32
	fetched := make(chan struct{}, 4)
	cfg := DefaultConfig()
	h := NewHandler(cfg, NewNonceStore(), host)
	s := NewScheduler(cfg, host, nil, nil)
	s.now = func() time.Time { return time.Unix(nowUnix.Load(), 0).UTC() }
	s.usageFetcher = func(authIndex, ua, orig string, timeout time.Duration) (*WhamUsageSnapshot, error) {
		fetchCalls.Add(1)
		fetched <- struct{}{}
		return &WhamUsageSnapshot{Allowed: true}, nil
	}
	s.mu.Lock()
	s.states["auth-2"] = &accountScheduleState{
		hasQuota:      true,
		allowed:       true,
		lastCheckedAt: baseNow.Add(-10 * time.Second), // inside 60s TTL, outside 5s force guard
		backoffUntil:  baseNow.Add(5 * time.Minute),
	}
	s.states["auth-removed"] = &accountScheduleState{
		hasQuota:      true,
		lastCheckedAt: baseNow,
	}
	s.mu.Unlock()
	h.SetScheduler(s)
	defer s.Stop()

	// Normal GET /auths prunes auth-removed, maps metadata fields, and skips cached/backed-off auth-2.
	resp1 := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
	})
	var out1 AuthsResponse
	if err := json.Unmarshal(resp1.Body, &out1); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if s.QuotaFor("auth-removed") != nil {
		t.Fatal("expected auth-removed pruned by GET /auths")
	}
	if out1.QuotaRefreshing || fetchCalls.Load() != 0 {
		t.Fatalf("expected no refresh without force, refreshing=%v calls=%d", out1.QuotaRefreshing, fetchCalls.Load())
	}
	if len(out1.Auths) != 2 || out1.Auths[0].ModTime != "2026-12-16T09:00:00Z" || out1.Auths[0].Note != "primary pool" || out1.Auths[0].UnavailableReason != "周限额已耗尽" {
		t.Fatalf("unexpected auth metadata: %+v", out1.Auths)
	}

	// GET /auths?force=1 bypasses quotaCacheTTL and backoffUntil for auth-2 (still skips disabled auth-1).
	resp2 := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
		Query:  url.Values{"force": {"1"}},
	})
	var out2 AuthsResponse
	_ = json.Unmarshal(resp2.Body, &out2)
	if !out2.QuotaRefreshing {
		t.Fatal("expected quota_refreshing=true for force=1")
	}
	select {
	case <-fetched:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for forced quota fetch")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		r := h.HandleManagement(abi.ManagementRequest{
			Method: http.MethodGet,
			Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
		})
		var o AuthsResponse
		_ = json.Unmarshal(r.Body, &o)
		if !o.QuotaRefreshing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for quota_refreshing to clear")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if fetchCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 forced fetch, got %d", fetchCalls.Load())
	}

	// Immediate repeat force=TRUE within minForceRefreshInterval (5s) is guarded.
	resp3 := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auth-warmup/auths",
		Query:  url.Values{"force": {"TRUE"}},
	})
	var out3 AuthsResponse
	_ = json.Unmarshal(resp3.Body, &out3)
	if out3.QuotaRefreshing || fetchCalls.Load() != 1 {
		t.Fatalf("expected minForceRefreshInterval guard, refreshing=%v calls=%d", out3.QuotaRefreshing, fetchCalls.Load())
	}
}
