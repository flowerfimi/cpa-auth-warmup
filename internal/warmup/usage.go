package warmup

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cpa-auth-warmup/internal/abi"
)

const (
	WhamUsageURL = "https://chatgpt.com/backend-api/wham/usage"

	windowActiveMarginSeconds    = 10
	weeklyWindowThresholdSeconds = 86400
	maxUsageResponseBytes        = 512 << 10 // 512 KiB
)

// ErrNotOAuth indicates an auth entry has no OAuth access_token (e.g. an API-key entry).
var ErrNotOAuth = errors.New("auth file has no oauth access_token")

// UsageHTTPError represents a non-2xx response from the Codex usage endpoint.
type UsageHTTPError struct {
	StatusCode int
	Body       string
}

func (e *UsageHTTPError) Error() string {
	if e.Body != "" {
		return fmt.Sprintf("wham/usage HTTP %d: %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("wham/usage HTTP %d", e.StatusCode)
}

// HostUsageClient abstracts host.auth.get and host.http.do callbacks.
type HostUsageClient interface {
	GetAuthFile(authIndex string) (abi.HostAuthGetResponse, error)
	DoHostHTTP(req abi.HostHTTPDoRequest) (abi.HostHTTPDoResponse, error)
}

// WhamWindow represents primary (5h) or secondary (weekly) quota window data.
type WhamWindow struct {
	UsedPercent        int   `json:"used_percent"`
	LimitWindowSeconds int64 `json:"limit_window_seconds"`
	ResetAfterSeconds  int64 `json:"reset_after_seconds"`
	ResetAt            int64 `json:"reset_at"`
}

// WhamUsageSnapshot holds the parsed rate_limit fields from /backend-api/wham/usage.
type WhamUsageSnapshot struct {
	Allowed         bool
	LimitReached    bool
	PrimaryWindow   *WhamWindow
	SecondaryWindow *WhamWindow
}

// IsWindowActive reports whether a quota window (5h or weekly) is currently active.
// A single warmup uses <1% so used_percent often stays 0 while the window IS active;
// therefore we check reset_at > now AND reset_after_seconds < limit_window_seconds - 10.
func IsWindowActive(w *WhamWindow, now time.Time) bool {
	if w == nil || w.ResetAt <= now.Unix() {
		return false
	}
	if w.LimitWindowSeconds > windowActiveMarginSeconds && w.ResetAfterSeconds >= w.LimitWindowSeconds-windowActiveMarginSeconds {
		return false
	}
	return true
}

// NormalizedWindows classifies primary_window and secondary_window into (fiveHour, weekly)
// using limit_window_seconds (>= 86400s => weekly, 0 < s < 86400 => 5h).
// This handles weekly-only plans where OpenAI puts the 7-day window in primary_window.
func (s *WhamUsageSnapshot) NormalizedWindows() (fiveHour *WhamWindow, weekly *WhamWindow) {
	if s == nil {
		return nil, nil
	}
	classify := func(w *WhamWindow, isPrimary bool) {
		if w == nil {
			return
		}
		switch {
		case w.LimitWindowSeconds >= weeklyWindowThresholdSeconds:
			if weekly == nil {
				weekly = w
			}
		case w.LimitWindowSeconds > 0:
			if fiveHour == nil {
				fiveHour = w
			}
		default:
			if isPrimary {
				if fiveHour == nil {
					fiveHour = w
				}
			} else if weekly == nil {
				weekly = w
			}
		}
	}
	classify(s.PrimaryWindow, true)
	classify(s.SecondaryWindow, false)
	return fiveHour, weekly
}

// WindowActive reports whether the 5h window is currently active.
func (s *WhamUsageSnapshot) WindowActive(now time.Time) bool {
	fiveHour, _ := s.NormalizedWindows()
	return IsWindowActive(fiveHour, now)
}

// NeedsWarmup reports whether the 5h window is idle/just-reset and ready to be activated.
func (s *WhamUsageSnapshot) NeedsWarmup(now time.Time) bool {
	if s == nil {
		return false
	}
	return !s.WindowActive(now)
}

func parseRFC3339Time(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// ParseNextRetryAfter parses a HostAuthFileEntry's next_retry_after timestamp.
func ParseNextRetryAfter(f abi.HostAuthFileEntry) (time.Time, bool) {
	return parseRFC3339Time(f.NextRetryAfter)
}

// IsEffectivelyUnavailable reports whether an auth entry is currently in an active cooldown.
// CPA's host.auth.list returns raw un-normalized unavailable=true even after next_retry_after
// has expired; when next_retry_after <= now, the auth is no longer unavailable.
func IsEffectivelyUnavailable(f abi.HostAuthFileEntry, now time.Time) bool {
	if !f.Unavailable {
		return false
	}
	if retryAt, ok := ParseNextRetryAfter(f); ok && !retryAt.After(now) {
		return false
	}
	return true
}

// EligibleForWarmup checks account and live upstream quota safety guards before auto-warming.
// Note: when wham/usage confirms allowed && !limit_reached and neither window is exhausted,
// CPA's stale in-memory auth.Unavailable flag does not block eligibility (we reset cooldown before triggering).
func (s *WhamUsageSnapshot) EligibleForWarmup(auth abi.HostAuthFileEntry) bool {
	if s == nil || !IsCodexAuth(auth) || auth.Disabled {
		return false
	}
	if !s.Allowed || s.LimitReached {
		return false
	}
	fiveHour, weekly := s.NormalizedWindows()
	if fiveHour != nil && fiveHour.UsedPercent >= 100 {
		return false
	}
	if weekly != nil && weekly.UsedPercent >= 100 {
		return false
	}
	return true
}

// IsCodexAuth returns true only for file-backed Codex OAuth credentials, excluding
// non-Codex entries and config-backed/runtime-only API keys (e.g. CPA v8.1.34+ codex:apikey:*).
func IsCodexAuth(f abi.HostAuthFileEntry) bool {
	if !strings.EqualFold(strings.TrimSpace(f.Provider), "codex") &&
		!strings.EqualFold(strings.TrimSpace(f.Type), "codex") {
		return false
	}
	if f.RuntimeOnly {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(f.Source), "config") ||
		strings.EqualFold(strings.TrimSpace(f.AccountType), "api_key") {
		return false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(f.ID)), "codex:apikey:") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(f.Name)), "codex:apikey:") {
		return false
	}
	return true
}

type codexAuthFileJSON struct {
	Type        string `json:"type"`
	AccessToken string `json:"access_token"`
	AccountID   string `json:"account_id"`
	PlanType    string `json:"plan_type"`
	IDToken     string `json:"id_token"`
	ProxyURL    string `json:"proxy_url"`
	ProxyURLAlt string `json:"proxy-url"`
}

// AuthIdentity holds local, non-secret identity metadata extracted via host.auth.get.
type AuthIdentity struct {
	TokenFP   string
	AccountID string
	PlanType  string
}

// IsAuthRevokedError reports whether an HTTP status or error message indicates an invalidated/revoked OAuth token.
func IsAuthRevokedError(statusCode int, errText string) bool {
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return true
	}
	lower := strings.ToLower(errText)
	return strings.Contains(lower, "token_revoked") ||
		strings.Contains(lower, "invalidated oauth token") ||
		strings.Contains(lower, "invalid_grant") ||
		strings.Contains(lower, "account_deactivated")
}

// IsRateLimitError reports whether an HTTP status or error message indicates quota/rate-limit exhaustion.
func IsRateLimitError(statusCode int, errText string) bool {
	if statusCode == http.StatusTooManyRequests {
		return true
	}
	return strings.Contains(strings.ToLower(errText), "usage_limit_reached")
}

// ReadAuthIdentity returns a local SHA-256 prefix of access_token along with account_id
// and plan_type using only host.auth.get (zero outbound HTTP calls, no raw token exposure).
func ReadAuthIdentity(host HostUsageClient, authIndex string) AuthIdentity {
	if host == nil || strings.TrimSpace(authIndex) == "" {
		return AuthIdentity{}
	}
	authResp, err := host.GetAuthFile(authIndex)
	if err != nil || len(authResp.JSON) == 0 {
		return AuthIdentity{}
	}
	var creds codexAuthFileJSON
	if err := json.Unmarshal(authResp.JSON, &creds); err != nil {
		return AuthIdentity{}
	}
	var id AuthIdentity
	if tok := strings.TrimSpace(creds.AccessToken); tok != "" {
		sum := sha256.Sum256([]byte(tok))
		id.TokenFP = hex.EncodeToString(sum[:8])
	}
	jwtAccountID, jwtPlanType := extractAuthClaimsFromJWT(creds.IDToken)
	id.AccountID = firstNonEmpty(creds.AccountID, jwtAccountID)
	id.PlanType = strings.ToLower(firstNonEmpty(creds.PlanType, jwtPlanType))
	return id
}

// FetchCodexUsage fetches the Codex 5h & weekly usage snapshot for authIndex.
func FetchCodexUsage(host HostUsageClient, authIndex, userAgent, originator string, timeout time.Duration) (*WhamUsageSnapshot, error) {
	if host == nil {
		return nil, errors.New("host usage client is not initialized")
	}

	authResp, err := host.GetAuthFile(authIndex)
	if err != nil {
		return nil, fmt.Errorf("host.auth.get failed: %w", err)
	}
	if len(authResp.JSON) == 0 {
		return nil, ErrNotOAuth
	}

	var creds codexAuthFileJSON
	if err := json.Unmarshal(authResp.JSON, &creds); err != nil {
		return nil, fmt.Errorf("parse auth json: %w", err)
	}

	accessToken := strings.TrimSpace(creds.AccessToken)
	if accessToken == "" {
		return nil, ErrNotOAuth
	}

	accountID := strings.TrimSpace(creds.AccountID)
	if accountID == "" {
		accountID, _ = extractAuthClaimsFromJWT(creds.IDToken)
	}

	headers := map[string][]string{
		"Authorization": {"Bearer " + accessToken},
		"Accept":        {"application/json"},
		"User-Agent":    {firstNonEmpty(userAgent, DefaultUsageUserAgent)},
		"Originator":    {firstNonEmpty(originator, DefaultUsageOriginator)},
	}
	if accountID != "" {
		headers["Chatgpt-Account-Id"] = []string{accountID}
	}

	var statusCode int
	var respBody []byte

	if proxyRaw := firstNonEmpty(creds.ProxyURL, creds.ProxyURLAlt); proxyRaw != "" {
		statusCode, respBody, err = doDirectProxyGET(WhamUsageURL, headers, proxyRaw, timeout)
		if err != nil {
			return nil, err
		}
	} else {
		httpResp, errDo := host.DoHostHTTP(abi.HostHTTPDoRequest{
			Method:  http.MethodGet,
			URL:     WhamUsageURL,
			Headers: headers,
		})
		if errDo != nil {
			return nil, fmt.Errorf("host.http.do failed: %w", errDo)
		}
		statusCode = httpResp.StatusCode
		respBody = httpResp.Body
	}

	if statusCode < 200 || statusCode >= 300 {
		return nil, &UsageHTTPError{
			StatusCode: statusCode,
			Body:       truncateRunes(string(respBody), maxDetailRunes),
		}
	}

	return parseWhamUsageJSON(respBody)
}

func normalizeProxyURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid auth proxy_url: %w", err)
	}
	if strings.EqualFold(parsed.Scheme, "socks5h") {
		parsed.Scheme = "socks5"
	}
	return parsed, nil
}

func doDirectProxyGET(targetURL string, headers map[string][]string, proxyRaw string, timeout time.Duration) (int, []byte, error) {
	proxyURL, err := normalizeProxyURL(proxyRaw)
	if err != nil {
		return 0, nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUsageResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func parseWhamUsageJSON(raw []byte) (*WhamUsageSnapshot, error) {
	var payload struct {
		RateLimit *struct {
			Allowed         bool        `json:"allowed"`
			LimitReached    bool        `json:"limit_reached"`
			PrimaryWindow   *WhamWindow `json:"primary_window"`
			SecondaryWindow *WhamWindow `json:"secondary_window"`
		} `json:"rate_limit"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("decode wham/usage json: %w", err)
	}
	if payload.RateLimit == nil {
		return nil, errors.New("wham/usage response missing rate_limit")
	}
	rawSnap := &WhamUsageSnapshot{
		Allowed:         payload.RateLimit.Allowed,
		LimitReached:    payload.RateLimit.LimitReached,
		PrimaryWindow:   payload.RateLimit.PrimaryWindow,
		SecondaryWindow: payload.RateLimit.SecondaryWindow,
	}
	fiveHour, weekly := rawSnap.NormalizedWindows()
	rawSnap.PrimaryWindow = fiveHour
	rawSnap.SecondaryWindow = weekly
	return rawSnap, nil
}

func extractAuthClaimsFromJWT(idToken string) (accountID, planType string) {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) < 2 {
		return "", ""
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return "", ""
	}
	authObj, ok := claims["https://api.openai.com/auth"].(map[string]any)
	if !ok {
		return "", ""
	}
	if id, ok := authObj["chatgpt_account_id"].(string); ok {
		accountID = strings.TrimSpace(id)
	}
	if plan, ok := authObj["chatgpt_plan_type"].(string); ok {
		planType = strings.TrimSpace(plan)
	}
	if planType == "" {
		if plan, ok := authObj["plan_type"].(string); ok {
			planType = strings.TrimSpace(plan)
		}
	}
	return accountID, planType
}
