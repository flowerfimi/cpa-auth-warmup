package warmup

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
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

	h := NewHandler(cfg, store, stubHostAuthClient{})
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
	h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{})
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
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{})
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
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{})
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
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{})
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

	h := NewHandler(cfg, store, stubHostAuthClient{})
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
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"target auth_index not reached"}}`))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	h := NewHandler(cfg, store, stubHostAuthClient{})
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
	if out.OK || out.StatusCode != http.StatusServiceUnavailable || out.Error != "target auth_index not reached" {
		t.Fatalf("unexpected failure payload: %+v", out)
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

	emptyAuth := h.HandleManagement(abi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/plugins/cpa-auth-warmup/trigger",
		Body:   []byte(`{"auth_index":"   "}`),
	})
	if emptyAuth.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty auth_index, got %d", emptyAuth.StatusCode)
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
	expectedErr := "usage_limit_reached (resets " + expectedShort + ")"
	if coolOut.Error != expectedErr {
		t.Fatalf("expected concise English quota-exhausted error %q, got %q", expectedErr, coolOut.Error)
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
	if disOut.OK || disOut.StatusCode != http.StatusConflict || disOut.Error != "auth disabled" {
		t.Fatalf("expected disabled conflict error, got %+v", disOut)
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

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream failed (failover blocked)"}}`))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.CPABaseURL = server.URL
	h := NewHandler(cfg, NewNonceStore(), dynamicHost)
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
	if out.Error != "usage_limit_reached (resets 12-16 05:09)" {
		t.Fatalf("expected concise English summary without raw JSON, got %q", out.Error)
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
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{})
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

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(rawErrJSON)
		}))
		defer server.Close()

		cfg := DefaultConfig()
		cfg.CPABaseURL = server.URL
		h := NewHandler(cfg, NewNonceStore(), stubHostAuthClient{})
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
		if out.OK || out.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 failure, got %+v", out)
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
