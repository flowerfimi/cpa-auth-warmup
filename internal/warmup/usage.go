package warmup

import (
	"encoding/base64"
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

	windowActiveMarginSeconds = 10
	maxUsageResponseBytes     = 512 << 10 // 512 KiB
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

// WindowActive reports whether the 5h window is currently active.
// A single warmup uses <1% so used_percent often stays 0 while the window IS active;
// therefore we check reset_at > now AND reset_after_seconds < limit_window_seconds - 10.
func (s *WhamUsageSnapshot) WindowActive(now time.Time) bool {
	if s == nil || s.PrimaryWindow == nil {
		return false
	}
	pw := s.PrimaryWindow
	if pw.ResetAt <= now.Unix() {
		return false
	}
	if pw.LimitWindowSeconds > windowActiveMarginSeconds && pw.ResetAfterSeconds >= pw.LimitWindowSeconds-windowActiveMarginSeconds {
		return false
	}
	return true
}

// NeedsWarmup reports whether the 5h window is idle/just-reset and ready to be activated.
func (s *WhamUsageSnapshot) NeedsWarmup(now time.Time) bool {
	if s == nil {
		return false
	}
	return !s.WindowActive(now)
}

// EligibleForWarmup checks account and quota safety guards before auto-warming.
func (s *WhamUsageSnapshot) EligibleForWarmup(auth abi.HostAuthFileEntry) bool {
	if s == nil || !IsCodexAuth(auth) || auth.Disabled || auth.Unavailable {
		return false
	}
	if !s.Allowed || s.LimitReached {
		return false
	}
	if s.SecondaryWindow != nil && s.SecondaryWindow.UsedPercent >= 100 {
		return false
	}
	return true
}

// IsCodexAuth returns true only for GPT Codex credentials (provider=="codex" or type=="codex").
func IsCodexAuth(f abi.HostAuthFileEntry) bool {
	return strings.EqualFold(strings.TrimSpace(f.Provider), "codex") ||
		strings.EqualFold(strings.TrimSpace(f.Type), "codex")
}

type codexAuthFileJSON struct {
	Type        string `json:"type"`
	AccessToken string `json:"access_token"`
	AccountID   string `json:"account_id"`
	IDToken     string `json:"id_token"`
	ProxyURL    string `json:"proxy_url"`
	ProxyURLAlt string `json:"proxy-url"`
}

// FetchCodexUsage fetches the Codex 5h & weekly usage snapshot for authIndex.
func FetchCodexUsage(host HostUsageClient, authIndex, userAgent string, timeout time.Duration) (*WhamUsageSnapshot, error) {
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
		accountID = extractAccountIDFromJWT(creds.IDToken)
	}

	headers := map[string][]string{
		"Authorization": {"Bearer " + accessToken},
		"Accept":        {"application/json"},
		"User-Agent":    {firstNonEmpty(userAgent, DefaultUserAgent)},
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
			Body:       truncateRunes(string(respBody), 180),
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
	return &WhamUsageSnapshot{
		Allowed:         payload.RateLimit.Allowed,
		LimitReached:    payload.RateLimit.LimitReached,
		PrimaryWindow:   payload.RateLimit.PrimaryWindow,
		SecondaryWindow: payload.RateLimit.SecondaryWindow,
	}, nil
}

func extractAccountIDFromJWT(idToken string) string {
	parts := strings.Split(strings.TrimSpace(idToken), ".")
	if len(parts) < 2 {
		return ""
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]any
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return ""
	}
	authObj, ok := claims["https://api.openai.com/auth"].(map[string]any)
	if !ok {
		return ""
	}
	if id, ok := authObj["chatgpt_account_id"].(string); ok {
		return strings.TrimSpace(id)
	}
	return ""
}
