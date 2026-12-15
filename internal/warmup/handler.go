package warmup

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"cpa-auth-warmup/internal/abi"
)

//go:embed ui/index.html
var embeddedIndexHTML []byte

const (
	routeAuthsRelative      = "/plugins/cpa-auth-warmup/auths"
	routeTriggerRelative    = "/plugins/cpa-auth-warmup/trigger"
	routeAutoWarmupRelative = "/plugins/cpa-auth-warmup/auto-warmup"
	routeAuthsFull          = "/v0/management/plugins/cpa-auth-warmup/auths"
	routeTriggerFull        = "/v0/management/plugins/cpa-auth-warmup/trigger"
	routeAutoWarmupFull     = "/v0/management/plugins/cpa-auth-warmup/auto-warmup"

	resourceIndexRelative = "/index.html"
	resourceIndexFull     = "/v0/resource/plugins/cpa-auth-warmup/index.html"
	resourceBaseFull      = "/v0/resource/plugins/cpa-auth-warmup"

	maxWarmupResponseBytes = 2 << 20 // 2 MiB
	maxDetailRunes         = 4000
	maxReplyPreviewRunes   = maxDetailRunes
	maxErrorSummaryRunes   = 180
)

// HostAuthClient abstracts CPA's host.auth.list, host.auth.models, and host.routing.reset_cooldown callbacks.
type HostAuthClient interface {
	ListAuthFiles() ([]abi.HostAuthFileEntry, error)
	ListAuthModels() ([]abi.HostAuthModelsEntry, error)
	ResetCooldown(authIndex string) error
}

// AuthItem matches the REST contract shared with the frontend UI.
type AuthItem struct {
	AuthIndex      string       `json:"auth_index"`
	Name           string       `json:"name"`
	Provider       string       `json:"provider"`
	Email          string       `json:"email"`
	Status         string       `json:"status"`
	Disabled       bool         `json:"disabled"`
	Unavailable    bool         `json:"unavailable,omitempty"`
	StatusMessage  string       `json:"status_message,omitempty"`
	NextRetryAfter string       `json:"next_retry_after,omitempty"`
	Models         []string     `json:"models"`
	Quota          *QuotaStatus `json:"quota,omitempty"`
}

// AuthsResponse is returned by GET /v0/management/plugins/cpa-auth-warmup/auths.
type AuthsResponse struct {
	DefaultModel           string            `json:"default_model"`
	DefaultReasoningEffort string            `json:"default_reasoning_effort"`
	Prompt                 string            `json:"prompt"`
	QuotaRefreshing        bool              `json:"quota_refreshing"`
	AutoWarmup             *AutoWarmupStatus `json:"auto_warmup,omitempty"`
	Auths                  []AuthItem        `json:"auths"`
}

// AutoWarmupRequest is accepted by POST /v0/management/plugins/cpa-auth-warmup/auto-warmup.
type AutoWarmupRequest struct {
	Enabled         *bool  `json:"enabled,omitempty"`
	Model           string `json:"model,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
	DelaySeconds    *int   `json:"delay_seconds,omitempty"`
	JitterSeconds   *int   `json:"jitter_seconds,omitempty"`
	ScanMinutes     *int   `json:"scan_minutes,omitempty"`
	ScanNow         bool   `json:"scan_now,omitempty"`
}

// AutoWarmupResponse is returned by POST /v0/management/plugins/cpa-auth-warmup/auto-warmup.
type AutoWarmupResponse struct {
	OK         bool             `json:"ok"`
	AutoWarmup AutoWarmupStatus `json:"auto_warmup"`
	Error      string           `json:"error,omitempty"`
}

// TriggerRequest is accepted by POST /v0/management/plugins/cpa-auth-warmup/trigger.
type TriggerRequest struct {
	AuthIndex       string `json:"auth_index"`
	Model           string `json:"model"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
}

// TriggerResponse is returned by POST /v0/management/plugins/cpa-auth-warmup/trigger.
type TriggerResponse struct {
	OK           bool   `json:"ok"`
	StatusCode   int    `json:"status_code"`
	DurationMs   int64  `json:"duration_ms"`
	Model        string `json:"model"`
	AuthIndex    string `json:"auth_index"`
	Prompt       string `json:"prompt,omitempty"`
	ReplyPreview string `json:"reply_preview"`
	Error        string `json:"error"`
	ErrorDetail  string `json:"error_detail,omitempty"`
}

// Handler serves the embedded management UI and REST endpoints for cpa-auth-warmup.
type Handler struct {
	mu         sync.RWMutex
	cfg        Config
	store      *NonceStore
	host       HostAuthClient
	scheduler  *Scheduler
	httpClient *http.Client
}

// NewHandler creates a Handler with the given config, nonce store, and host auth client.
func NewHandler(cfg Config, store *NonceStore, host HostAuthClient) *Handler {
	return &Handler{
		cfg:   cfg,
		store: store,
		host:  host,
	}
}

// SetScheduler attaches the post-5h-reset auto-warmup scheduler to the handler.
func (h *Handler) SetScheduler(s *Scheduler) {
	h.mu.Lock()
	h.scheduler = s
	h.mu.Unlock()
}

func (h *Handler) getScheduler() *Scheduler {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.scheduler
}

// SetHTTPClient overrides the HTTP client used for loopback warmup calls (intended for tests).
func (h *Handler) SetHTTPClient(client *http.Client) {
	h.mu.Lock()
	h.httpClient = client
	h.mu.Unlock()
}

// UpdateConfig atomically swaps the active plugin configuration (used by plugin.reconfigure).
func (h *Handler) UpdateConfig(cfg Config) {
	h.mu.Lock()
	h.cfg = cfg
	h.mu.Unlock()
}

// Config returns a copy of the active plugin configuration.
func (h *Handler) Config() Config {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.cfg
}

// RegisterManagement returns the Management API routes and browser UI resource for CPA.
func (h *Handler) RegisterManagement() abi.ManagementRegistrationResponse {
	return abi.ManagementRegistrationResponse{
		Routes: []abi.ManagementRoute{
			{
				Method:      http.MethodGet,
				Path:        routeAuthsRelative,
				Description: "列出当前 CPA 所有认证文件及可用模型",
			},
			{
				Method:      http.MethodPost,
				Path:        routeTriggerRelative,
				Description: "向指定 auth_index 触发一次单账号预热请求",
			},
			{
				Method:      http.MethodPost,
				Path:        routeAutoWarmupRelative,
				Description: "开关或配置 5h 额度刷新后自动预热调度器",
			},
		},
		Resources: []abi.ResourceRoute{
			{
				Path:        resourceIndexRelative,
				Menu:        "单账号预热",
				Description: "单账号一键预热管理页面",
			},
		},
	}
}

// HandleManagement dispatches incoming management.handle requests.
func (h *Handler) HandleManagement(req abi.ManagementRequest) abi.ManagementResponse {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	path := normalizeRoutePath(req.Path)

	switch {
	case method == http.MethodGet && (path == resourceIndexFull || path == resourceIndexRelative || path == resourceBaseFull || path == "/"):
		return h.handleResourceUI()
	case method == http.MethodGet && (path == routeAuthsFull || path == routeAuthsRelative):
		return h.handleListAuths()
	case method == http.MethodPost && (path == routeTriggerFull || path == routeTriggerRelative):
		return h.handleTrigger(req.Body)
	case method == http.MethodPost && (path == routeAutoWarmupFull || path == routeAutoWarmupRelative):
		return h.handleAutoWarmup(req.Body)
	default:
		return jsonResponse(http.StatusNotFound, map[string]string{
			"error": "not found",
		})
	}
}

func (h *Handler) handleResourceUI() abi.ManagementResponse {
	return abi.ManagementResponse{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Cache-Control": []string{"no-cache"},
		},
		Body: embeddedIndexHTML,
	}
}

func (h *Handler) handleListAuths() abi.ManagementResponse {
	if h.host == nil {
		return jsonResponse(http.StatusInternalServerError, map[string]string{
			"error": "host auth client is not initialized",
		})
	}

	files, err := h.host.ListAuthFiles()
	if err != nil {
		return jsonResponse(http.StatusBadGateway, map[string]string{
			"error": fmt.Sprintf("读取认证文件列表失败: %v", err),
		})
	}

	modelsByAuthIndex := make(map[string][]string)
	modelsByID := make(map[string][]string)
	if credModels, errModels := h.host.ListAuthModels(); errModels == nil {
		for _, entry := range credModels {
			cleaned := dedupeNonEmpty(entry.Models)
			if key := strings.TrimSpace(entry.AuthIndex); key != "" {
				modelsByAuthIndex[key] = cleaned
			}
			if key := strings.TrimSpace(entry.ID); key != "" {
				modelsByID[key] = cleaned
			}
		}
	}

	codexFiles := make([]abi.HostAuthFileEntry, 0, len(files))
	for _, f := range files {
		if IsCodexAuth(f) {
			codexFiles = append(codexFiles, f)
		}
	}

	sched := h.getScheduler()
	quotaRefreshing := false
	if sched != nil {
		quotaRefreshing = sched.RefreshQuotasAsync(codexFiles)
	}

	now := time.Now()
	auths := make([]AuthItem, 0, len(codexFiles))
	for _, f := range codexFiles {
		authIndex := authIndexOf(f)
		name := firstNonEmpty(f.Name, f.Label, f.Email, f.ID, authIndex)
		provider := firstNonEmpty(f.Provider, f.Type)

		var quota *QuotaStatus
		if sched != nil {
			quota = sched.QuotaFor(authIndex)
		}

		effUnavailable := IsEffectivelyUnavailable(f, now)
		if effUnavailable && quotaShowsAvailable(quota) {
			effUnavailable = false
		}

		status := strings.TrimSpace(f.Status)
		if status == "" {
			if f.Disabled {
				status = "disabled"
			} else if effUnavailable {
				status = "unavailable"
			} else {
				status = "active"
			}
		} else if f.Unavailable && !effUnavailable && strings.EqualFold(status, "error") {
			status = "active"
		}

		nextRetryAfter := strings.TrimSpace(f.NextRetryAfter)
		if !effUnavailable {
			nextRetryAfter = ""
		}

		models := modelsByAuthIndex[authIndex]
		if len(models) == 0 && strings.TrimSpace(f.ID) != "" {
			models = modelsByID[strings.TrimSpace(f.ID)]
		}
		if models == nil {
			models = []string{}
		}

		auths = append(auths, AuthItem{
			AuthIndex:      authIndex,
			Name:           name,
			Provider:       provider,
			Email:          strings.TrimSpace(f.Email),
			Status:         status,
			Disabled:       f.Disabled,
			Unavailable:    effUnavailable,
			StatusMessage:  strings.TrimSpace(f.StatusMessage),
			NextRetryAfter: nextRetryAfter,
			Models:         models,
			Quota:          quota,
		})
	}

	cfg := h.Config()
	promptDefault := firstNonEmpty(cfg.Prompt, DefaultPrompt)
	var autoStatus *AutoWarmupStatus
	if sched != nil {
		st := sched.Status()
		autoStatus = &st
	} else {
		autoStatus = &AutoWarmupStatus{
			Enabled:         cfg.AutoWarmupEnabled,
			Model:           cfg.DefaultModel,
			ReasoningEffort: cfg.DefaultReasoningEffort,
			Prompt:          promptDefault,
			DelaySeconds:    cfg.AutoWarmupDelaySeconds,
			JitterSeconds:   cfg.AutoWarmupJitterSeconds,
			ScanMinutes:     cfg.AutoWarmupScanMinutes,
		}
	}

	return jsonResponse(http.StatusOK, AuthsResponse{
		DefaultModel:           cfg.DefaultModel,
		DefaultReasoningEffort: cfg.DefaultReasoningEffort,
		Prompt:                 promptDefault,
		QuotaRefreshing:        quotaRefreshing,
		AutoWarmup:             autoStatus,
		Auths:                  auths,
	})
}

func (h *Handler) handleAutoWarmup(body []byte) abi.ManagementResponse {
	var req AutoWarmupRequest
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return jsonResponse(http.StatusBadRequest, AutoWarmupResponse{
				OK:    false,
				Error: fmt.Sprintf("请求 JSON 解析失败: %v", err),
			})
		}
	}

	if req.DelaySeconds != nil && (*req.DelaySeconds < MinAutoWarmupDelaySeconds || *req.DelaySeconds > MaxAutoWarmupDelaySeconds) {
		return jsonResponse(http.StatusBadRequest, AutoWarmupResponse{
			OK:    false,
			Error: "延迟秒数需在 5 到 3600 之间",
		})
	}
	if req.JitterSeconds != nil && (*req.JitterSeconds < MinAutoWarmupJitterSeconds || *req.JitterSeconds > MaxAutoWarmupJitterSeconds) {
		return jsonResponse(http.StatusBadRequest, AutoWarmupResponse{
			OK:    false,
			Error: "随机抖动需在 0 到 3600 秒之间",
		})
	}
	if req.ScanMinutes != nil && (*req.ScanMinutes < MinAutoWarmupScanMinutes || *req.ScanMinutes > MaxAutoWarmupScanMinutes) {
		return jsonResponse(http.StatusBadRequest, AutoWarmupResponse{
			OK:    false,
			Error: "巡检间隔需在 5 到 1440 分钟之间",
		})
	}

	sched := h.getScheduler()
	if sched == nil {
		cfg := h.Config()
		return jsonResponse(http.StatusOK, AutoWarmupResponse{
			OK: true,
			AutoWarmup: AutoWarmupStatus{
				Enabled:         cfg.AutoWarmupEnabled,
				Model:           cfg.DefaultModel,
				ReasoningEffort: cfg.DefaultReasoningEffort,
				Prompt:          firstNonEmpty(cfg.Prompt, DefaultPrompt),
				DelaySeconds:    cfg.AutoWarmupDelaySeconds,
				JitterSeconds:   cfg.AutoWarmupJitterSeconds,
				ScanMinutes:     cfg.AutoWarmupScanMinutes,
			},
		})
	}

	status := sched.SetRuntime(req.Enabled, req.Model, req.ReasoningEffort, req.Prompt, req.DelaySeconds, req.JitterSeconds, req.ScanMinutes, req.ScanNow)
	return jsonResponse(http.StatusOK, AutoWarmupResponse{
		OK:         true,
		AutoWarmup: status,
	})
}

func (h *Handler) handleTrigger(body []byte) abi.ManagementResponse {
	var req TriggerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return jsonResponse(http.StatusBadRequest, TriggerResponse{
			OK:         false,
			StatusCode: http.StatusBadRequest,
			Error:      fmt.Sprintf("请求 JSON 解析失败: %v", err),
		})
	}

	authIndex := strings.TrimSpace(req.AuthIndex)
	if authIndex == "" {
		return jsonResponse(http.StatusBadRequest, TriggerResponse{
			OK:         false,
			StatusCode: http.StatusBadRequest,
			Error:      "auth_index 不能为空",
		})
	}

	result := h.Trigger(authIndex, req.Model, req.ReasoningEffort, req.Prompt)
	if sched := h.getScheduler(); sched != nil {
		if result.OK {
			sched.RecordOptimisticWarmupSuccess(authIndex, time.Now())
		} else if IsAuthRevokedError(result.StatusCode, result.Error) || IsAuthRevokedError(result.StatusCode, result.ErrorDetail) {
			sched.RecordAuthRevoked(authIndex, firstNonEmpty(result.ErrorDetail, result.Error))
		}
	}
	return jsonResponse(http.StatusOK, result)
}

// Trigger executes a single targeted warmup request through CPA's standard API and interceptor.
// Shared by both manual POST /trigger and the post-5h-reset auto-warmup scheduler.
func (h *Handler) Trigger(authIndex, model, reasoningEffort, prompt string) TriggerResponse {
	cfg := h.Config()
	authIndex = strings.TrimSpace(authIndex)
	model = strings.TrimSpace(model)
	if model == "" {
		model = cfg.DefaultModel
	}
	resolvedPrompt := PickRandomPrompt(firstNonEmpty(prompt, cfg.Prompt, DefaultPrompt))
	resolvedInstructions := firstNonEmpty(cfg.Instructions, DefaultInstructions())

	if targetAuth := h.findAuthByIndex(authIndex); targetAuth != nil {
		if targetAuth.Disabled {
			return TriggerResponse{
				OK:         false,
				StatusCode: http.StatusConflict,
				Model:      model,
				AuthIndex:  authIndex,
				Prompt:     resolvedPrompt,
				Error:      "auth disabled",
			}
		}
		effUnavailable := IsEffectivelyUnavailable(*targetAuth, time.Now())
		if effUnavailable {
			if sched := h.getScheduler(); sched != nil && quotaShowsAvailable(sched.QuotaFor(authIndex)) {
				effUnavailable = false
			}
		}
		if effUnavailable {
			return TriggerResponse{
				OK:          false,
				StatusCode:  http.StatusServiceUnavailable,
				Model:       model,
				AuthIndex:   authIndex,
				Prompt:      resolvedPrompt,
				Error:       formatAuthUnavailableError(targetAuth),
				ErrorDetail: truncateRunes(targetAuth.StatusMessage, maxDetailRunes),
			}
		}
		// Clear CPA's stale in-memory cooldown so CPA's router selects this credential cleanly.
		if targetAuth.Unavailable && h.host != nil {
			_ = h.host.ResetCooldown(authIndex)
		}
	}

	nonce, err := h.store.Issue(authIndex, cfg.Timeout()+15*time.Second)
	if err != nil {
		return TriggerResponse{
			OK:         false,
			StatusCode: http.StatusInternalServerError,
			Model:      model,
			AuthIndex:  authIndex,
			Prompt:     resolvedPrompt,
			Error:      fmt.Sprintf("生成一次性校验凭证失败: %v", err),
		}
	}
	defer h.store.Delete(nonce)

	sessionID, err := generateUUIDv4()
	if err != nil {
		return TriggerResponse{
			OK:         false,
			StatusCode: http.StatusInternalServerError,
			Model:      model,
			AuthIndex:  authIndex,
			Prompt:     resolvedPrompt,
			Error:      fmt.Sprintf("生成会话 ID 失败: %v", err),
		}
	}

	resolvedEffort := resolveReasoningEffort(reasoningEffort, cfg.DefaultReasoningEffort)
	payload, err := buildWarmupPayload(cfg.Endpoint, model, resolvedEffort, resolvedPrompt, resolvedInstructions, sessionID)
	if err != nil {
		return TriggerResponse{
			OK:         false,
			StatusCode: http.StatusInternalServerError,
			Model:      model,
			AuthIndex:  authIndex,
			Prompt:     resolvedPrompt,
			Error:      fmt.Sprintf("构造预热请求体失败: %v", err),
		}
	}

	targetURL := cfg.CPABaseURL + cfg.Endpoint
	httpReq, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return TriggerResponse{
			OK:         false,
			StatusCode: http.StatusInternalServerError,
			Model:      model,
			AuthIndex:  authIndex,
			Prompt:     resolvedPrompt,
			Error:      fmt.Sprintf("构造 HTTP 请求失败: %v", err),
		}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if cfg.Endpoint == EndpointChatComplete {
		httpReq.Header.Set("Accept", "application/json")
	} else {
		httpReq.Header.Set("Accept", "text/event-stream")
	}
	httpReq.Header.Set("User-Agent", cfg.UserAgent)
	httpReq.Header.Set("Originator", cfg.Originator)
	httpReq.Header.Set("Session-Id", sessionID)
	httpReq.Header.Set(HeaderWarmupAuthIndex, authIndex)
	httpReq.Header.Set(HeaderWarmupNonce, nonce)
	if cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}

	client := h.getHTTPClient(cfg)
	start := time.Now()
	resp, err := client.Do(httpReq)
	durationMs := time.Since(start).Milliseconds()
	if err != nil {
		fullErr := fmt.Sprintf("回环请求 CPA 失败: %v", err)
		summary := truncateRunes(fullErr, maxErrorSummaryRunes)
		detail := ""
		if utf8.RuneCountInString(fullErr) > maxErrorSummaryRunes {
			detail = truncateRunes(fullErr, maxDetailRunes)
		}
		return TriggerResponse{
			OK:          false,
			StatusCode:  0,
			DurationMs:  durationMs,
			Model:       model,
			AuthIndex:   authIndex,
			Prompt:      resolvedPrompt,
			Error:       summary,
			ErrorDetail: detail,
		}
	}
	defer resp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWarmupResponseBytes))
	if readErr != nil {
		fullErr := fmt.Sprintf("读取响应内容失败: %v", readErr)
		summary := truncateRunes(fullErr, maxErrorSummaryRunes)
		detail := ""
		if utf8.RuneCountInString(fullErr) > maxErrorSummaryRunes {
			detail = truncateRunes(fullErr, maxDetailRunes)
		}
		return TriggerResponse{
			OK:          false,
			StatusCode:  resp.StatusCode,
			DurationMs:  durationMs,
			Model:       model,
			AuthIndex:   authIndex,
			Prompt:      resolvedPrompt,
			Error:       summary,
			ErrorDetail: detail,
		}
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return TriggerResponse{
			OK:           true,
			StatusCode:   resp.StatusCode,
			DurationMs:   durationMs,
			Model:        model,
			AuthIndex:    authIndex,
			Prompt:       resolvedPrompt,
			ReplyPreview: extractReplyPreview(respBody, maxReplyPreviewRunes),
		}
	}

	errMsg := extractErrorMessage(resp.StatusCode, respBody)
	rawRespDetail := truncateRunes(string(bytes.TrimSpace(respBody)), maxDetailRunes)
	errorDetail := rawRespDetail

	if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable {
		var statusMsg, nextRetry, primaryReset, secondaryReset string
		var primaryPct, secondaryPct int
		if targetAuth := h.findAuthByIndex(authIndex); targetAuth != nil {
			statusMsg = targetAuth.StatusMessage
			nextRetry = targetAuth.NextRetryAfter
		}
		if sched := h.getScheduler(); sched != nil {
			if q := sched.QuotaFor(authIndex); q != nil {
				primaryPct = q.PrimaryUsedPercent
				primaryReset = q.PrimaryResetAt
				secondaryPct = q.SecondaryUsedPercent
				secondaryReset = q.SecondaryResetAt
			}
		}
		if strings.TrimSpace(statusMsg) != "" {
			errorDetail = truncateRunes(statusMsg, maxDetailRunes)
		}
		quotaReset := primaryReset
		if secondaryPct >= 100 && secondaryReset != "" {
			quotaReset = secondaryReset
		}
		if summary := summarizeUpstreamError(statusMsg, nextRetry, primaryPct >= 100 || secondaryPct >= 100, quotaReset); summary != "" {
			errMsg = summary
		} else if resp.StatusCode == http.StatusBadGateway {
			errMsg = "upstream failed (failover blocked)"
		}
	}

	return TriggerResponse{
		OK:          false,
		StatusCode:  resp.StatusCode,
		DurationMs:  durationMs,
		Model:       model,
		AuthIndex:   authIndex,
		Prompt:      resolvedPrompt,
		Error:       errMsg,
		ErrorDetail: errorDetail,
	}
}

func (h *Handler) findAuthByIndex(authIndex string) *abi.HostAuthFileEntry {
	if h.host == nil || authIndex == "" {
		return nil
	}
	files, err := h.host.ListAuthFiles()
	if err != nil {
		return nil
	}
	for i := range files {
		if strings.TrimSpace(files[i].AuthIndex) == authIndex || (strings.TrimSpace(files[i].AuthIndex) == "" && strings.TrimSpace(files[i].ID) == authIndex) {
			entry := files[i]
			return &entry
		}
	}
	return nil
}

func formatAuthUnavailableError(entry *abi.HostAuthFileEntry) string {
	raw := strings.TrimSpace(entry.StatusMessage)
	errType, errMsg := parseErrorStatusMessage(raw)
	reset := formatShortResetTime(entry.NextRetryAfter)

	if isUsageLimitReached(errType, raw) {
		if reset != "" {
			return "usage_limit_reached (resets " + reset + ")"
		}
		return "usage_limit_reached"
	}

	reason := firstNonEmpty(errMsg, errType)
	if reason != "" {
		shortReason := truncateRunes(reason, 80)
		if reset != "" {
			return "auth unavailable (resets " + reset + "): " + shortReason
		}
		return "auth unavailable: " + shortReason
	}
	if reset != "" {
		return "auth unavailable (resets " + reset + ")"
	}
	return "auth unavailable"
}

func summarizeUpstreamError(statusMessage, nextRetryAfter string, quotaExhausted bool, quotaResetAt string) string {
	raw := strings.TrimSpace(statusMessage)
	errType, errMsg := parseErrorStatusMessage(raw)

	if quotaExhausted || isUsageLimitReached(errType, raw) {
		reset := formatShortResetTime(firstNonEmpty(nextRetryAfter, quotaResetAt))
		if reset != "" {
			return "usage_limit_reached (resets " + reset + ")"
		}
		return "usage_limit_reached"
	}

	reason := firstNonEmpty(errMsg, errType)
	if reason == "" {
		return ""
	}
	shortReason := truncateRunes(reason, 80)
	if reset := formatShortResetTime(nextRetryAfter); reset != "" {
		return "upstream failed (resets " + reset + "): " + shortReason
	}
	return "upstream failed: " + shortReason
}

func parseErrorStatusMessage(raw string) (errType, errMsg string) {
	if raw == "" {
		return "", ""
	}
	var parsed struct {
		Error struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
		return firstNonEmpty(parsed.Error.Type, parsed.Error.Code, parsed.Type),
			firstNonEmpty(parsed.Error.Message, parsed.Message)
	}
	return "", raw
}

func isUsageLimitReached(errType, raw string) bool {
	return strings.EqualFold(errType, "usage_limit_reached") ||
		strings.Contains(strings.ToLower(raw), "usage_limit_reached")
}

func quotaShowsAvailable(q *QuotaStatus) bool {
	if q == nil || q.LastCheckedAt == "" || q.CheckError != "" {
		return false
	}
	if !q.Allowed || q.LimitReached {
		return false
	}
	if q.HasPrimaryWindow && q.PrimaryUsedPercent >= 100 {
		return false
	}
	if q.HasSecondaryWindow && q.SecondaryUsedPercent >= 100 {
		return false
	}
	return true
}

func formatShortResetTime(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.Format("01-02 15:04")
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Format("01-02 15:04")
	}
	return truncateRunes(s, 20)
}

func (h *Handler) getHTTPClient(cfg Config) *http.Client {
	h.mu.RLock()
	client := h.httpClient
	h.mu.RUnlock()
	if client != nil {
		return client
	}
	return &http.Client{Timeout: cfg.Timeout()}
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func resolveReasoningEffort(requested, fallback string) string {
	effort := strings.ToLower(strings.TrimSpace(requested))
	if effort == "" {
		effort = strings.ToLower(strings.TrimSpace(fallback))
	}
	if effort == "" || effort == "auto" || effort == "default" {
		return ""
	}
	return effort
}

func buildWarmupPayload(endpoint, model, reasoningEffort, prompt, instructions, sessionID string) ([]byte, error) {
	resolvedPrompt := firstNonEmpty(prompt, FixedPrompt)
	if endpoint == EndpointChatComplete {
		body := map[string]any{
			"model": model,
			"messages": []map[string]string{
				{
					"role":    "user",
					"content": resolvedPrompt,
				},
			},
			"stream": false,
		}
		if reasoningEffort != "" {
			body["reasoning_effort"] = reasoningEffort
		}
		return json.Marshal(body)
	}

	resolvedInstructions := firstNonEmpty(instructions, DefaultInstructions())
	body := map[string]any{
		"model":        model,
		"instructions": resolvedInstructions,
		"input": []map[string]any{
			{
				"type": "message",
				"role": "user",
				"content": []map[string]string{
					{
						"type": "input_text",
						"text": resolvedPrompt,
					},
				},
			},
		},
		"tools": []map[string]any{
			{
				"type":        "function",
				"name":        "exec_command",
				"description": "Runs a command in a shell session and returns its output.",
				"strict":      false,
				"parameters": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"cmd": map[string]any{
							"type":        "string",
							"description": "Shell command to execute.",
						},
					},
					"required": []string{"cmd"},
				},
			},
		},
		"tool_choice":         "auto",
		"parallel_tool_calls": true,
		"include":             []string{"reasoning.encrypted_content"},
		"text": map[string]string{
			"verbosity": "low",
		},
		"stream": true,
		"store":  false,
	}
	if sessionID != "" {
		body["prompt_cache_key"] = sessionID
	}
	if reasoningEffort != "" {
		body["reasoning"] = map[string]string{
			"effort":  reasoningEffort,
			"summary": "auto",
		}
	}
	return json.Marshal(body)
}

func extractReplyPreview(body []byte, maxRunes int) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}

	if preview := extractSSEReplyPreview(trimmed, maxRunes); preview != "" {
		return preview
	}

	if preview := extractJSONReplyPreview(trimmed, maxRunes); preview != "" {
		return preview
	}

	return truncateRunes(string(trimmed), maxRunes)
}

func extractSSEReplyPreview(body []byte, maxRunes int) string {
	if !bytes.Contains(body, []byte("data:")) {
		return ""
	}

	var deltaBuf strings.Builder
	var completedText string

	for _, rawLine := range bytes.Split(body, []byte("\n")) {
		line := bytes.TrimSpace(rawLine)
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		data := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
			continue
		}

		var ev struct {
			Type     string          `json:"type"`
			Delta    string          `json:"delta"`
			Response json.RawMessage `json:"response"`
		}
		if err := json.Unmarshal(data, &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "response.output_text.delta":
			if ev.Delta != "" {
				deltaBuf.WriteString(ev.Delta)
			}
		case "response.completed":
			if len(ev.Response) > 0 {
				if text := extractJSONReplyPreview(ev.Response, maxRunes); text != "" {
					completedText = text
				}
			}
		default:
			if len(ev.Response) > 0 && completedText == "" {
				if text := extractJSONReplyPreview(ev.Response, maxRunes); text != "" {
					completedText = text
				}
			}
		}
	}

	if completedText != "" {
		return truncateRunes(completedText, maxRunes)
	}
	if text := strings.TrimSpace(deltaBuf.String()); text != "" {
		return truncateRunes(text, maxRunes)
	}
	return ""
}

func extractJSONReplyPreview(body []byte, maxRunes int) string {
	var parsed struct {
		OutputText string `json:"output_text"`
		Output     []struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Text string `json:"text"`
		} `json:"choices"`
	}

	if err := json.Unmarshal(body, &parsed); err == nil {
		if text := strings.TrimSpace(parsed.OutputText); text != "" {
			return truncateRunes(text, maxRunes)
		}
		var parts []string
		for _, item := range parsed.Output {
			for _, c := range item.Content {
				if t := strings.TrimSpace(c.Text); t != "" {
					parts = append(parts, t)
				}
			}
		}
		if len(parts) > 0 {
			return truncateRunes(strings.Join(parts, "\n"), maxRunes)
		}
		for _, choice := range parsed.Choices {
			if t := strings.TrimSpace(choice.Message.Content); t != "" {
				return truncateRunes(t, maxRunes)
			}
			if t := strings.TrimSpace(choice.Text); t != "" {
				return truncateRunes(t, maxRunes)
			}
		}
	}

	return ""
}

func extractErrorMessage(statusCode int, body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return fmt.Sprintf("HTTP %d", statusCode)
	}

	var parsed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(trimmed, &parsed); err == nil {
		if msg := strings.TrimSpace(parsed.Error.Message); msg != "" {
			return truncateRunes(msg, maxErrorSummaryRunes)
		}
		if msg := strings.TrimSpace(parsed.Message); msg != "" {
			return truncateRunes(msg, maxErrorSummaryRunes)
		}
	}

	return truncateRunes(string(trimmed), maxErrorSummaryRunes)
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes]) + "…"
}

func normalizeRoutePath(raw string) string {
	p := strings.TrimSpace(raw)
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func dedupeNonEmpty(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		if _, exists := seen[v]; exists {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func jsonResponse(statusCode int, payload any) abi.ManagementResponse {
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{"error":"failed to serialize response"}`)
		statusCode = http.StatusInternalServerError
	}
	return abi.ManagementResponse{
		StatusCode: statusCode,
		Headers: http.Header{
			"Content-Type":  []string{"application/json; charset=utf-8"},
			"Cache-Control": []string{"no-store"},
		},
		Body: raw,
	}
}
