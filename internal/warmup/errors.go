package warmup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"cpa-auth-warmup/internal/abi"
)

// Stable machine-readable error codes shared with the management UI.
const (
	ErrCodeAuthDisabled       = "auth_disabled"
	ErrCodeAuthNotFound       = "auth_not_found"
	ErrCodeUsageLimitWeekly   = "usage_limit_weekly"
	ErrCodeUsageLimit5h       = "usage_limit_5h"
	ErrCodeUsageLimitReached  = "usage_limit_reached"
	ErrCodeAuthUnavailable    = "auth_unavailable"
	ErrCodeTokenRevoked       = "token_revoked"
	ErrCodeCPAAPIKeyInvalid   = "cpa_api_key_invalid"
	ErrCodeTargetNotReached   = "target_not_reached"
	ErrCodeModelUnavailable   = "model_unavailable"
	ErrCodeFailoverBlocked    = "failover_blocked"
	ErrCodeUpstreamRateLimit  = "upstream_rate_limit"
	ErrCodeUpstreamError      = "upstream_error"
	ErrCodeTimeout            = "timeout"
	ErrCodeLoopbackNetworkErr = "loopback_network_error"
	ErrCodeInvalidRequest     = "invalid_request"
	ErrCodeInternalError      = "internal_error"

	weeklyWindowThresholdMinutes = 1440
)

// WarmupDiagnostic carries a structured, user-facing failure classification without secrets.
type WarmupDiagnostic struct {
	Code        string
	Summary     string
	Hint        string
	Detail      string
	Intercepted bool
}

type upstreamErrorFields struct {
	Type               string `json:"type"`
	Code               string `json:"code"`
	Message            string `json:"message"`
	PlanType           string `json:"plan_type"`
	LimitWindowMinutes int64  `json:"limit_window_minutes"`
	ResetsAt           int64  `json:"resets_at"`
	ResetsInSeconds    int64  `json:"resets_in_seconds"`
}

type parsedUpstreamError struct {
	Type               string
	Code               string
	Message            string
	PlanType           string
	LimitWindowMinutes int64
	ResetsAt           int64
	ResetsInSeconds    int64
	Raw                string
}

func (p parsedUpstreamError) resolveResetTime(now time.Time) time.Time {
	if p.ResetsAt > 0 {
		return time.Unix(p.ResetsAt, 0)
	}
	if p.ResetsInSeconds > 0 {
		return now.Add(time.Duration(p.ResetsInSeconds) * time.Second)
	}
	return time.Time{}
}

func parseParsedError(raw string) parsedUpstreamError {
	trimmed := strings.TrimSpace(raw)
	out := parsedUpstreamError{Raw: trimmed}
	if trimmed == "" {
		return out
	}

	jsonCandidate := trimmed
	if !strings.HasPrefix(jsonCandidate, "{") {
		if start := strings.IndexByte(jsonCandidate, '{'); start >= 0 {
			if end := strings.LastIndexByte(jsonCandidate, '}'); end > start {
				jsonCandidate = jsonCandidate[start : end+1]
			}
		}
	}
	if !strings.HasPrefix(jsonCandidate, "{") {
		out.Message = trimmed
		return out
	}

	var top struct {
		Error json.RawMessage `json:"error"`
		upstreamErrorFields
	}
	if err := json.Unmarshal([]byte(jsonCandidate), &top); err != nil {
		out.Message = trimmed
		return out
	}

	var nested upstreamErrorFields
	var nestedStr string
	if len(bytes.TrimSpace(top.Error)) > 0 {
		if err := json.Unmarshal(top.Error, &nested); err != nil {
			_ = json.Unmarshal(top.Error, &nestedStr)
		}
	}

	out.Type = firstNonEmpty(nested.Type, top.Type)
	out.Code = firstNonEmpty(nested.Code, top.Code)
	out.Message = firstNonEmpty(nested.Message, top.Message, nestedStr)
	out.PlanType = firstNonEmpty(nested.PlanType, top.PlanType)
	out.LimitWindowMinutes = firstPositiveInt64(nested.LimitWindowMinutes, top.LimitWindowMinutes)
	out.ResetsAt = firstPositiveInt64(nested.ResetsAt, top.ResetsAt)
	out.ResetsInSeconds = firstPositiveInt64(nested.ResetsInSeconds, top.ResetsInSeconds)
	return out
}

func firstPositiveInt64(values ...int64) int64 {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}

func isUsageLimitError(p parsedUpstreamError, raw string) bool {
	return strings.EqualFold(p.Type, "usage_limit_reached") ||
		strings.EqualFold(p.Code, "usage_limit_reached") ||
		strings.Contains(strings.ToLower(raw), "usage_limit_reached")
}

func isTokenRevokedPayload(p parsedUpstreamError, raw string) bool {
	return IsAuthRevokedError(0, p.Type+" "+p.Code+" "+p.Message+" "+raw)
}

func isQuotaExhausted(q *QuotaStatus) bool {
	if q == nil || q.LastCheckedAt == "" || q.CheckError != "" {
		return false
	}
	return (q.HasPrimaryWindow && q.PrimaryUsedPercent >= 100) ||
		(q.HasSecondaryWindow && q.SecondaryUsedPercent >= 100)
}

func isTriggerAuthRevoked(resp TriggerResponse) bool {
	if resp.ErrorCode != "" {
		return resp.ErrorCode == ErrCodeTokenRevoked
	}
	return IsAuthRevokedError(resp.StatusCode, resp.ErrorDetail)
}

func isTriggerRateLimit(resp TriggerResponse) bool {
	if resp.ErrorCode != "" {
		switch resp.ErrorCode {
		case ErrCodeUsageLimitWeekly, ErrCodeUsageLimit5h, ErrCodeUsageLimitReached, ErrCodeUpstreamRateLimit:
			return true
		default:
			return false
		}
	}
	return IsRateLimitError(resp.StatusCode, resp.ErrorDetail)
}

func classifyUsageLimit(parsed parsedUpstreamError, nextRetryAfter string, quota *QuotaStatus, now time.Time, preferQuotaReset bool) (code, summary, hint string) {
	switch {
	case preferQuotaReset && quota != nil && quota.HasSecondaryWindow && quota.SecondaryUsedPercent >= 100:
		code = ErrCodeUsageLimitWeekly
	case preferQuotaReset && quota != nil && quota.HasPrimaryWindow && quota.PrimaryUsedPercent >= 100:
		code = ErrCodeUsageLimit5h
	case parsed.LimitWindowMinutes >= weeklyWindowThresholdMinutes:
		code = ErrCodeUsageLimitWeekly
	case parsed.LimitWindowMinutes > 0:
		code = ErrCodeUsageLimit5h
	case quota != nil && quota.HasSecondaryWindow && quota.SecondaryUsedPercent >= 100:
		code = ErrCodeUsageLimitWeekly
	case quota != nil && quota.HasPrimaryWindow && quota.PrimaryUsedPercent >= 100:
		code = ErrCodeUsageLimit5h
	default:
		code = ErrCodeUsageLimitReached
	}

	var quotaResetAt string
	if quota != nil {
		if code == ErrCodeUsageLimitWeekly {
			quotaResetAt = firstNonEmpty(quota.SecondaryResetAt, quota.PrimaryResetAt)
		} else {
			quotaResetAt = firstNonEmpty(quota.PrimaryResetAt, quota.SecondaryResetAt)
		}
	}

	resetLabel := ""
	parsedReset := parsed.resolveResetTime(now)
	switch {
	case preferQuotaReset && quotaResetAt != "":
		resetLabel = formatShortResetTime(quotaResetAt)
	case !parsedReset.IsZero():
		resetLabel = parsedReset.Format("01-02 15:04")
	default:
		resetLabel = formatShortResetTime(firstNonEmpty(nextRetryAfter, quotaResetAt))
	}

	var label string
	switch code {
	case ErrCodeUsageLimitWeekly:
		label = "周限额已耗尽"
		hint = "请等待周限额重置后再试，或切换其他可用账号；开启自动预热后会在重置后自动激活。"
	case ErrCodeUsageLimit5h:
		label = "5h 限额已耗尽"
		hint = "请等待 5h 窗口重置后再试，或切换其他可用账号。"
	default:
		label = "账号限额已耗尽"
		hint = "请等待限额窗口重置后再试，可点击「查看完整」核对上游返回的重置时间。"
	}
	if resetLabel != "" {
		summary = fmt.Sprintf("%s（预计 %s 重置）", label, resetLabel)
	} else {
		summary = label
	}
	return code, truncateRunes(summary, maxErrorSummaryRunes), hint
}

func classifyTriggerFailure(statusCode int, rawBody string, outcome NonceOutcome, targetAuth *abi.HostAuthFileEntry, quota *QuotaStatus, model string, now time.Time) WarmupDiagnostic {
	rawResp := strings.TrimSpace(rawBody)
	var statusMsg, nextRetry string
	if targetAuth != nil {
		statusMsg = strings.TrimSpace(targetAuth.StatusMessage)
		nextRetry = strings.TrimSpace(targetAuth.NextRetryAfter)
	}

	if !outcome.Matched && (statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden) {
		return WarmupDiagnostic{
			Code:    ErrCodeCPAAPIKeyInvalid,
			Summary: fmt.Sprintf("CPA 接口鉴权失败（HTTP %d），请求未到达目标账号", statusCode),
			Hint:    "请检查插件配置中的 api_key 或环境变量 CPA_WARMUP_API_KEY 是否与 CPA 的 api-keys 一致。",
			Detail:  truncateRunes(rawResp, maxDetailRunes),
		}
	}

	if !outcome.Matched && outcome.SkipCount > 0 && statusCode == http.StatusServiceUnavailable {
		return WarmupDiagnostic{
			Code:    ErrCodeTargetNotReached,
			Summary: fmt.Sprintf("未路由到目标账号（已跳过 %d 个其他候选凭证）", outcome.SkipCount),
			Hint:    "请确认目标账号处于可用且未冷却状态，并在 CPA 配置中适当调大 max-retry-credentials（需大于当前账号总数）。",
			Detail:  truncateRunes(firstNonEmpty(rawResp, statusMsg), maxDetailRunes),
		}
	}

	if !outcome.Matched && outcome.SkipCount == 0 && (statusCode == http.StatusBadRequest || statusCode == http.StatusNotFound || statusCode == http.StatusServiceUnavailable) {
		return WarmupDiagnostic{
			Code:    ErrCodeModelUnavailable,
			Summary: truncateRunes(fmt.Sprintf("模型 %s 当前不可用或无可用路由候选（HTTP %d）", firstNonEmpty(model, DefaultModel), statusCode), maxErrorSummaryRunes),
			Hint:    "请核对 CPA 已注册模型列表及目标账号是否支持该模型；同时确认 endpoint 配置与所选模型匹配。",
			Detail:  truncateRunes(rawResp, maxDetailRunes),
		}
	}

	effectiveRaw := rawResp
	if outcome.Matched && (statusCode == http.StatusBadGateway || statusCode == http.StatusServiceUnavailable) && statusMsg != "" {
		effectiveRaw = statusMsg
	} else if effectiveRaw == "" && statusMsg != "" {
		effectiveRaw = statusMsg
	}
	effectiveErr := parseParsedError(effectiveRaw)
	detail := truncateRunes(firstNonEmpty(effectiveRaw, rawResp), maxDetailRunes)

	if isUsageLimitError(effectiveErr, effectiveRaw) {
		code, summary, hint := classifyUsageLimit(effectiveErr, nextRetry, quota, now, false)
		return WarmupDiagnostic{
			Code:    code,
			Summary: summary,
			Hint:    hint,
			Detail:  detail,
		}
	}

	if isTokenRevokedPayload(effectiveErr, effectiveRaw) || (outcome.Matched && (statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden)) {
		tag := firstNonEmpty(effectiveErr.Code, effectiveErr.Type)
		summary := fmt.Sprintf("登录令牌已失效或被吊销（HTTP %d）", statusCode)
		if tag != "" {
			summary = fmt.Sprintf("登录令牌已失效或被吊销（HTTP %d，%s）", statusCode, tag)
		}
		return WarmupDiagnostic{
			Code:    ErrCodeTokenRevoked,
			Summary: truncateRunes(summary, maxErrorSummaryRunes),
			Hint:    "请在 CPA 中重新登录并替换该账号的 OAuth 凭证；更换令牌后插件会自动恢复，无需重启。",
			Detail:  detail,
		}
	}

	if (statusCode == http.StatusTooManyRequests || statusCode == http.StatusBadGateway || statusCode == http.StatusServiceUnavailable) && isQuotaExhausted(quota) {
		code, summary, hint := classifyUsageLimit(effectiveErr, nextRetry, quota, now, true)
		return WarmupDiagnostic{
			Code:    code,
			Summary: summary,
			Hint:    hint,
			Detail:  detail,
		}
	}

	if statusCode == http.StatusTooManyRequests {
		resetLabel := ""
		if t := effectiveErr.resolveResetTime(now); !t.IsZero() {
			resetLabel = t.Format("01-02 15:04")
		} else {
			resetLabel = formatShortResetTime(nextRetry)
		}
		summary := "上游触发瞬时频率限制（HTTP 429）"
		if resetLabel != "" {
			summary = fmt.Sprintf("上游触发瞬时频率限制（预计 %s 后恢复）", resetLabel)
		}
		return WarmupDiagnostic{
			Code:    ErrCodeUpstreamRateLimit,
			Summary: summary,
			Hint:    "属于短期并发或 RPM 限流，请稍后重试；自动预热会在退避结束后重新尝试。",
			Detail:  detail,
		}
	}

	if outcome.Matched && outcome.BlockedFailover {
		summary := "目标账号上游请求失败，已阻断向其他账号切换"
		if statusMsg != "" {
			if reason := firstNonEmpty(effectiveErr.Message, effectiveErr.Type, effectiveErr.Code); reason != "" {
				summary += "：" + truncateRunes(reason, 80)
			}
		}
		return WarmupDiagnostic{
			Code:    ErrCodeFailoverBlocked,
			Summary: truncateRunes(summary, maxErrorSummaryRunes),
			Hint:    "已阻止向其他账号泄漏请求。请点击「查看完整」核对上游错误详情，或稍后重试。",
			Detail:  detail,
		}
	}

	reason := firstNonEmpty(effectiveErr.Message, effectiveErr.Type, effectiveErr.Code)
	var prefix, hint string
	switch {
	case statusCode >= 500:
		prefix = fmt.Sprintf("上游返回服务端异常（HTTP %d）", statusCode)
		hint = "属于上游或 CPA 临时异常，请稍后重试，或点击「查看完整」核对原始响应。"
	case statusCode >= 400:
		prefix = fmt.Sprintf("上游拒绝请求（HTTP %d）", statusCode)
		hint = "请核对模型名称、推理强度与请求参数，并点击「查看完整」查看原始错误信息。"
	default:
		prefix = fmt.Sprintf("请求返回异常状态（HTTP %d）", statusCode)
		hint = "请点击「查看完整」查看原始响应内容。"
	}
	summary := prefix
	if reason != "" {
		summary += "：" + truncateRunes(reason, 80)
	}
	return WarmupDiagnostic{
		Code:    ErrCodeUpstreamError,
		Summary: truncateRunes(summary, maxErrorSummaryRunes),
		Hint:    hint,
		Detail:  detail,
	}
}

type authContextDetail struct {
	AuthIndex      string `json:"auth_index,omitempty"`
	Status         string `json:"status,omitempty"`
	ModTime        string `json:"modtime,omitempty"`
	Note           string `json:"note,omitempty"`
	NextRetryAfter string `json:"next_retry_after,omitempty"`
	StatusMessage  string `json:"status_message,omitempty"`
	ProbeError     string `json:"probe_error,omitempty"`
}

func buildAuthContextDetail(entry *abi.HostAuthFileEntry, probeErr error) string {
	var ctx authContextDetail
	if entry != nil {
		ctx.AuthIndex = authIndexOf(*entry)
		ctx.Status = strings.TrimSpace(entry.Status)
		ctx.ModTime = strings.TrimSpace(entry.ModTime)
		ctx.Note = truncateRunes(entry.Note, 500)
		ctx.NextRetryAfter = strings.TrimSpace(entry.NextRetryAfter)
		ctx.StatusMessage = truncateRunes(entry.StatusMessage, 2500)
	}
	if probeErr != nil {
		ctx.ProbeError = truncateRunes(probeErr.Error(), 600)
	}
	raw, err := json.Marshal(ctx)
	if err != nil || string(raw) == "{}" {
		return ""
	}
	return truncateRunes(string(raw), maxDetailRunes)
}

func formatDisabledDiagnostic(entry *abi.HostAuthFileEntry) WarmupDiagnostic {
	summary := "账号已在 CPA 中禁用"
	if entry != nil {
		if modShort := formatShortResetTime(entry.ModTime); modShort != "" {
			summary = fmt.Sprintf("账号已在 CPA 中禁用（%s 更新）", modShort)
		}
	}
	return WarmupDiagnostic{
		Code:        ErrCodeAuthDisabled,
		Summary:     summary,
		Hint:        "已禁用的账号会跳过预热与额度巡检；如需恢复，请先在 CPA 凭证管理中重新启用该账号。",
		Detail:      buildAuthContextDetail(entry, nil),
		Intercepted: true,
	}
}

func formatNotFoundDiagnostic(authIndex string) WarmupDiagnostic {
	raw, _ := json.Marshal(authContextDetail{AuthIndex: strings.TrimSpace(authIndex)})
	return WarmupDiagnostic{
		Code:        ErrCodeAuthNotFound,
		Summary:     truncateRunes(fmt.Sprintf("未找到目标账号凭证（%s）", strings.TrimSpace(authIndex)), maxErrorSummaryRunes),
		Hint:        "该凭证可能已在 CPA 中被删除或重新导入，请点击「刷新列表」同步最新账号列表。",
		Detail:      string(raw),
		Intercepted: true,
	}
}

func formatUnavailableDiagnostic(entry *abi.HostAuthFileEntry, quota *QuotaStatus, probeErr error, now time.Time) WarmupDiagnostic {
	var rawMsg, nextRetry string
	if entry != nil {
		rawMsg = strings.TrimSpace(entry.StatusMessage)
		nextRetry = strings.TrimSpace(entry.NextRetryAfter)
	}
	parsed := parseParsedError(rawMsg)
	detail := buildAuthContextDetail(entry, probeErr)

	if isUsageLimitError(parsed, rawMsg) || isQuotaExhausted(quota) {
		preferQuotaReset := probeErr == nil && isQuotaExhausted(quota)
		code, summary, hint := classifyUsageLimit(parsed, nextRetry, quota, now, preferQuotaReset)
		if probeErr != nil {
			hint += " 本次实时探活失败，已按 CPA 冷却记录拦截，详情见「查看完整」。"
		}
		return WarmupDiagnostic{
			Code:        code,
			Summary:     summary,
			Hint:        hint,
			Detail:      detail,
			Intercepted: true,
		}
	}

	resetLabel := ""
	if t := parsed.resolveResetTime(now); !t.IsZero() {
		resetLabel = t.Format("01-02 15:04")
	} else {
		resetLabel = formatShortResetTime(nextRetry)
	}
	summary := "账号在 CPA 中处于冷却或不可用状态"
	if resetLabel != "" {
		summary += fmt.Sprintf("（预计 %s 恢复）", resetLabel)
	}
	if reason := firstNonEmpty(parsed.Message, parsed.Type, parsed.Code); reason != "" {
		summary += "：" + truncateRunes(reason, 80)
	}
	hint := "请等待冷却结束或限额恢复后重试，可点击「查看完整」查看 CPA 冷却详情。"
	if probeErr != nil {
		hint = "实时额度探活失败，已按 CPA 冷却状态跳过发送；请检查网络或代理后重试，或在「查看完整」查看探活错误。"
	}
	return WarmupDiagnostic{
		Code:        ErrCodeAuthUnavailable,
		Summary:     truncateRunes(summary, maxErrorSummaryRunes),
		Hint:        hint,
		Detail:      detail,
		Intercepted: true,
	}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func classifyNetworkError(err error, targetURL string, timeoutSeconds int) WarmupDiagnostic {
	if isTimeoutError(err) {
		summary := "回环请求 CPA 超时"
		if timeoutSeconds > 0 {
			summary = fmt.Sprintf("回环请求 CPA 超时（超过 %d 秒）", timeoutSeconds)
		}
		return WarmupDiagnostic{
			Code:    ErrCodeTimeout,
			Summary: summary,
			Hint:    fmt.Sprintf("请确认 %s 响应正常，并在上游较慢时适当调大 timeout_seconds。", targetURL),
			Detail:  truncateRunes(err.Error(), maxDetailRunes),
		}
	}
	return WarmupDiagnostic{
		Code:    ErrCodeLoopbackNetworkErr,
		Summary: truncateRunes(fmt.Sprintf("无法连接 CPA 回环地址 %s：%v", targetURL, err), maxErrorSummaryRunes),
		Hint:    "请确认 CPA 服务正在运行，且 cpa_base_url（含容器网络地址与端口）配置正确。",
		Detail:  truncateRunes(err.Error(), maxDetailRunes),
	}
}

func classifyUsageError(err error) (summary, hint, detail string) {
	if err == nil {
		return "", "", ""
	}
	detail = truncateRunes(err.Error(), maxDetailRunes)

	var httpErr *UsageHTTPError
	if errors.As(err, &httpErr) {
		parsed := parseParsedError(httpErr.Body)
		tag := firstNonEmpty(parsed.Code, parsed.Type)
		msg := firstNonEmpty(parsed.Message, tag)

		switch {
		case httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden || isTokenRevokedPayload(parsed, httpErr.Body):
			summary = fmt.Sprintf("额度查询鉴权失败（HTTP %d）", httpErr.StatusCode)
			if tag != "" {
				summary = fmt.Sprintf("额度查询鉴权失败（HTTP %d，%s）", httpErr.StatusCode, tag)
			}
			hint = "该账号的 OAuth 令牌可能已失效或被吊销，请在 CPA 中重新登录替换；更换令牌后会自动恢复。"
		case httpErr.StatusCode == http.StatusTooManyRequests:
			summary = "额度查询触发频率限制（HTTP 429）"
			if tag != "" {
				summary = fmt.Sprintf("额度查询触发频率限制（HTTP 429，%s）", tag)
			}
			hint = "wham/usage 接口暂时限流，插件会自动退避并在稍后重试。"
		case httpErr.StatusCode >= 500:
			summary = fmt.Sprintf("额度查询遇到上游服务端异常（HTTP %d）", httpErr.StatusCode)
			if msg != "" {
				summary += "：" + truncateRunes(msg, 80)
			}
			hint = "属于上游临时故障，请稍后重试或等待下次巡检。"
		default:
			summary = fmt.Sprintf("额度查询返回异常（HTTP %d）", httpErr.StatusCode)
			if msg != "" {
				summary += "：" + truncateRunes(msg, 80)
			}
			hint = "请点击「查看完整」核对上游返回的原始错误信息。"
		}
		return truncateRunes(summary, maxErrorSummaryRunes), hint, detail
	}

	raw := err.Error()
	switch {
	case strings.Contains(raw, "host.auth.get failed"):
		return "读取本地认证文件失败", "请确认该凭证仍在 CPA 中存在且文件可读，可点击「刷新列表」重试。", detail
	case strings.Contains(raw, "parse auth json"):
		return "解析本地认证文件 JSON 失败", "请检查 CPA 中的凭证 JSON 文件格式是否完整有效。", detail
	case strings.Contains(raw, "decode wham/usage json"), strings.Contains(raw, "missing rate_limit"):
		return "解析额度响应 JSON 失败", "上游返回了非预期格式，请检查代理或点击「查看完整」排查。", detail
	case strings.Contains(raw, "host.http.do failed"), strings.Contains(raw, "invalid auth proxy_url"):
		return "通过代理或网络请求额度接口失败", "请检查 CPA 全局 proxy-url 或该账号独立 proxy_url 的连通性与格式。", detail
	case isTimeoutError(err):
		return "查询额度接口超时", "请检查账号独立代理或网络延迟，插件会自动退避重试。", detail
	default:
		return truncateRunes("查询额度失败："+raw, maxErrorSummaryRunes), "请检查网络连接、代理配置或点击「查看完整」查看详细错误。", detail
	}
}

func formatUnavailableReason(entry abi.HostAuthFileEntry) string {
	raw := strings.TrimSpace(entry.StatusMessage)
	if raw == "" {
		return ""
	}
	parsed := parseParsedError(raw)
	if isUsageLimitError(parsed, raw) {
		switch {
		case parsed.LimitWindowMinutes >= weeklyWindowThresholdMinutes:
			return "周限额已耗尽"
		case parsed.LimitWindowMinutes > 0:
			return "5h 限额已耗尽"
		default:
			return "账号限额已耗尽"
		}
	}
	if isTokenRevokedPayload(parsed, raw) {
		return "登录令牌已失效或被吊销"
	}
	reason := firstNonEmpty(parsed.Message, parsed.Type, parsed.Code, raw)
	return truncateRunes(reason, 100)
}

func formatShortResetTime(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if t, ok := parseRFC3339Time(s); ok {
		return t.Format("01-02 15:04")
	}
	return truncateRunes(s, 20)
}
