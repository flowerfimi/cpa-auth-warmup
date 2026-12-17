package warmup

import (
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"cpa-auth-warmup/internal/abi"
)

//go:embed codex_instructions.txt
var embeddedCodexInstructions string

const (
	PluginID      = "cpa-auth-warmup"
	PluginVersion = "0.4.3"

	DefaultModel                  = "gpt-6-luna"
	DefaultReasoningEffort        = "low"
	DefaultUserAgent              = "Codex Desktop/0.177.1 (Ubuntu 24.4.0; x86_64) unknown (Codex Desktop; 26.1212.32238)"
	DefaultOriginator             = "Codex Desktop"
	DefaultUsageUserAgent         = "codex-tui/0.154.0 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.154.0)"
	DefaultUsageOriginator        = "codex-tui"
	FixedPrompt                   = "你好呀~"
	DefaultPrompt                 = "你好呀~|嗨，你好呀~|早呀~|晚上好呀~|好久不见~"
	DefaultBaseURL                = "http://127.0.0.1:8317"
	EndpointResponses             = "/v1/responses"
	EndpointChatComplete          = "/v1/chat/completions"
	DefaultEndpoint               = EndpointResponses
	DefaultTimeoutSeconds         = 60
	DefaultAutoWarmupEnabled      = false
	DefaultAutoWarmupDelaySeconds = 60
	MinAutoWarmupDelaySeconds     = 5
	MaxAutoWarmupDelaySeconds     = 3600
	DefaultAutoWarmupJitterSeconds = 180
	MinAutoWarmupJitterSeconds     = 0
	MaxAutoWarmupJitterSeconds     = 3600
	DefaultAutoWarmupScanMinutes  = 60
	MinAutoWarmupScanMinutes      = 5
	MaxAutoWarmupScanMinutes      = 1440

	HeaderWarmupAuthIndex = "X-Warmup-Auth-Index"
	HeaderWarmupNonce     = "X-Warmup-Nonce"

	EnvAPIKey = "CPA_WARMUP_API_KEY"
)

// Config holds runtime settings parsed from CPA's plugins.configs.cpa-auth-warmup block.
type Config struct {
	CPABaseURL              string `json:"cpa_base_url"`
	APIKey                  string `json:"api_key"`
	Endpoint                string `json:"endpoint"`
	DefaultModel            string `json:"default_model"`
	DefaultReasoningEffort  string `json:"default_reasoning_effort"`
	Prompt                  string `json:"prompt"`
	Instructions            string `json:"instructions"`
	UserAgent               string `json:"user_agent"`
	Originator              string `json:"originator"`
	UsageUserAgent          string `json:"usage_user_agent"`
	UsageOriginator         string `json:"usage_originator"`
	TimeoutSeconds          int    `json:"timeout_seconds"`
	AutoWarmupEnabled       bool   `json:"auto_warmup_enabled"`
	AutoWarmupDelaySeconds  int    `json:"auto_warmup_delay_seconds"`
	AutoWarmupJitterSeconds int    `json:"auto_warmup_jitter_seconds"`
	AutoWarmupScanMinutes   int    `json:"auto_warmup_scan_minutes"`
}

// DefaultConfig returns the baseline plugin configuration.
func DefaultConfig() Config {
	return Config{
		CPABaseURL:              DefaultBaseURL,
		Endpoint:                DefaultEndpoint,
		DefaultModel:            DefaultModel,
		DefaultReasoningEffort:  DefaultReasoningEffort,
		Prompt:                  DefaultPrompt,
		Instructions:            DefaultInstructions(),
		UserAgent:               DefaultUserAgent,
		Originator:              DefaultOriginator,
		UsageUserAgent:          DefaultUsageUserAgent,
		UsageOriginator:         DefaultUsageOriginator,
		TimeoutSeconds:          DefaultTimeoutSeconds,
		AutoWarmupEnabled:       DefaultAutoWarmupEnabled,
		AutoWarmupDelaySeconds:  DefaultAutoWarmupDelaySeconds,
		AutoWarmupJitterSeconds: DefaultAutoWarmupJitterSeconds,
		AutoWarmupScanMinutes:   DefaultAutoWarmupScanMinutes,
	}
}

// DefaultInstructions returns the embedded Codex CLI system instructions.
func DefaultInstructions() string {
	return strings.TrimSpace(embeddedCodexInstructions)
}

// PickRandomPrompt splits raw on '|' or '\n', trims empty segments, and returns one candidate uniformly at random.
func PickRandomPrompt(raw string) string {
	candidates := splitPromptCandidates(raw)
	if len(candidates) == 0 {
		return FixedPrompt
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(candidates))))
	if err != nil {
		return candidates[0]
	}
	return candidates[n.Int64()]
}

func splitPromptCandidates(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '|' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// Timeout returns the configured HTTP timeout as a time.Duration.
func (c Config) Timeout() time.Duration {
	if c.TimeoutSeconds <= 0 {
		return DefaultTimeoutSeconds * time.Second
	}
	return time.Duration(c.TimeoutSeconds) * time.Second
}

// ConfigFields describes plugin configuration fields for CPA Management metadata.
func ConfigFields() []abi.ConfigField {
	return []abi.ConfigField{
		{
			Name:        "cpa_base_url",
			Type:        "string",
			Default:     DefaultBaseURL,
			Description: "本地 CPA 服务监听地址，用于将预热请求回环发送到 CPA 标准接口",
		},
		{
			Name:        "api_key",
			Type:        "string",
			Default:     "",
			Description: "调用 CPA 标准接口所用的 API Key（留空时回退读取环境变量 CPA_WARMUP_API_KEY）",
		},
		{
			Name:        "endpoint",
			Type:        "enum",
			Default:     DefaultEndpoint,
			EnumValues:  []string{EndpointResponses, EndpointChatComplete},
			Description: "预热请求使用的 CPA 标准接口路径",
		},
		{
			Name:        "default_model",
			Type:        "string",
			Default:     DefaultModel,
			Description: "管理界面默认选中的预热模型",
		},
		{
			Name:        "default_reasoning_effort",
			Type:        "enum",
			Default:     DefaultReasoningEffort,
			EnumValues:  []string{"low", "medium", "high", "auto"},
			Description: "预热请求默认使用的推理强度（auto 表示不传 reasoning 字段）",
		},
		{
			Name:        "prompt",
			Type:        "string",
			Default:     DefaultPrompt,
			Description: "预热请求默认提示词（支持使用 | 分隔多条，每次随机抽取一条）",
		},
		{
			Name:        "instructions",
			Type:        "string",
			Default:     "",
			Description: "自定义 /v1/responses 的 Codex instructions（留空则使用内置 Codex CLI 指令）",
		},
		{
			Name:        "user_agent",
			Type:        "string",
			Default:     DefaultUserAgent,
			Description: "回环发送到 CPA 标准接口时使用的 User-Agent",
		},
		{
			Name:        "originator",
			Type:        "string",
			Default:     DefaultOriginator,
			Description: "回环发送到 CPA 标准接口时使用的 Originator 请求头",
		},
		{
			Name:        "usage_user_agent",
			Type:        "string",
			Default:     DefaultUsageUserAgent,
			Description: "直连查询 Codex wham/usage 时使用的 User-Agent（默认与 CPA 出站伪装一致）",
		},
		{
			Name:        "usage_originator",
			Type:        "string",
			Default:     DefaultUsageOriginator,
			Description: "直连查询 Codex wham/usage 时使用的 Originator（默认与 CPA 出站伪装一致）",
		},
		{
			Name:        "timeout_seconds",
			Type:        "integer",
			Default:     DefaultTimeoutSeconds,
			Description: "单次预热请求的 HTTP 超时秒数",
		},
		{
			Name:        "auto_warmup_enabled",
			Type:        "boolean",
			Default:     DefaultAutoWarmupEnabled,
			Description: "是否在 Codex 5h 额度窗口刷新后自动触发一次预热请求",
		},
		{
			Name:        "auto_warmup_delay_seconds",
			Type:        "integer",
			Default:     DefaultAutoWarmupDelaySeconds,
			Description: "5h 窗口到期后延迟多少秒再触发自动预热（最小 5 秒）",
		},
		{
			Name:        "auto_warmup_jitter_seconds",
			Type:        "integer",
			Default:     DefaultAutoWarmupJitterSeconds,
			Description: "单账号自动预热额外随机错峰抖动上限秒数（0 到 3600 秒）",
		},
		{
			Name:        "auto_warmup_scan_minutes",
			Type:        "integer",
			Default:     DefaultAutoWarmupScanMinutes,
			Description: "后台定期巡检新启用账号或状态变化的间隔分钟数（最小 5 分钟）",
		},
	}
}

// ParseConfigYAML parses flat YAML (or JSON) config bytes delivered in plugin.register / plugin.reconfigure.
func ParseConfigYAML(raw []byte) (Config, error) {
	cfg := DefaultConfig()
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" {
		if strings.HasPrefix(trimmed, "{") {
			if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
				return Config{}, fmt.Errorf("parse json config: %w", err)
			}
		} else {
			if err := parseFlatYAML(trimmed, &cfg); err != nil {
				return Config{}, err
			}
		}
	}
	return cfg.normalize()
}

func (c Config) normalize() (Config, error) {
	c.CPABaseURL = strings.TrimRight(strings.TrimSpace(c.CPABaseURL), "/")
	if c.CPABaseURL == "" {
		c.CPABaseURL = DefaultBaseURL
	}

	c.APIKey = strings.TrimSpace(c.APIKey)
	if c.APIKey == "" {
		c.APIKey = strings.TrimSpace(os.Getenv(EnvAPIKey))
	}

	c.Endpoint = strings.TrimSpace(c.Endpoint)
	if c.Endpoint == "" {
		c.Endpoint = DefaultEndpoint
	}
	if !strings.HasPrefix(c.Endpoint, "/") {
		c.Endpoint = "/" + c.Endpoint
	}
	if c.Endpoint != EndpointResponses && c.Endpoint != EndpointChatComplete {
		return Config{}, fmt.Errorf("unsupported endpoint %q: must be %q or %q", c.Endpoint, EndpointResponses, EndpointChatComplete)
	}

	c.DefaultModel = strings.TrimSpace(c.DefaultModel)
	if c.DefaultModel == "" {
		c.DefaultModel = DefaultModel
	}

	c.DefaultReasoningEffort = strings.ToLower(strings.TrimSpace(c.DefaultReasoningEffort))
	if c.DefaultReasoningEffort == "" {
		c.DefaultReasoningEffort = DefaultReasoningEffort
	}

	c.Prompt = strings.TrimSpace(c.Prompt)
	if c.Prompt == "" {
		c.Prompt = DefaultPrompt
	}

	c.Instructions = strings.TrimSpace(c.Instructions)
	if c.Instructions == "" {
		c.Instructions = DefaultInstructions()
	}

	c.UserAgent = strings.TrimSpace(c.UserAgent)
	if c.UserAgent == "" {
		c.UserAgent = DefaultUserAgent
	}

	c.Originator = strings.TrimSpace(c.Originator)
	if c.Originator == "" {
		c.Originator = DefaultOriginator
	}

	c.UsageUserAgent = strings.TrimSpace(c.UsageUserAgent)
	if c.UsageUserAgent == "" {
		c.UsageUserAgent = DefaultUsageUserAgent
	}

	c.UsageOriginator = strings.TrimSpace(c.UsageOriginator)
	if c.UsageOriginator == "" {
		c.UsageOriginator = DefaultUsageOriginator
	}

	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = DefaultTimeoutSeconds
	}
	c.AutoWarmupDelaySeconds, c.AutoWarmupJitterSeconds, c.AutoWarmupScanMinutes = normalizeAutoWarmupTiming(
		c.AutoWarmupDelaySeconds,
		c.AutoWarmupJitterSeconds,
		c.AutoWarmupScanMinutes,
	)
	return c, nil
}

func normalizeAutoWarmupTiming(delaySeconds, jitterSeconds, scanMinutes int) (int, int, int) {
	if delaySeconds <= 0 {
		delaySeconds = DefaultAutoWarmupDelaySeconds
	} else if delaySeconds < MinAutoWarmupDelaySeconds {
		delaySeconds = MinAutoWarmupDelaySeconds
	} else if delaySeconds > MaxAutoWarmupDelaySeconds {
		delaySeconds = MaxAutoWarmupDelaySeconds
	}
	if jitterSeconds < MinAutoWarmupJitterSeconds {
		jitterSeconds = MinAutoWarmupJitterSeconds
	} else if jitterSeconds > MaxAutoWarmupJitterSeconds {
		jitterSeconds = MaxAutoWarmupJitterSeconds
	}
	if scanMinutes <= 0 {
		scanMinutes = DefaultAutoWarmupScanMinutes
	} else if scanMinutes < MinAutoWarmupScanMinutes {
		scanMinutes = MinAutoWarmupScanMinutes
	} else if scanMinutes > MaxAutoWarmupScanMinutes {
		scanMinutes = MaxAutoWarmupScanMinutes
	}
	return delaySeconds, jitterSeconds, scanMinutes
}

func parseFlatYAML(input string, cfg *Config) error {
	lines := strings.Split(input, "\n")
	for idx, rawLine := range lines {
		noCR := strings.TrimSuffix(rawLine, "\r")
		if len(noCR) > 0 && (noCR[0] == ' ' || noCR[0] == '\t') {
			// Skip indented nested YAML blocks (e.g. CPA Plugin Store's injected store: metadata).
			continue
		}
		line := strings.TrimSpace(noCR)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || line == "---" || line == "..." {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return fmt.Errorf("config_yaml line %d: expected key: value", idx+1)
		}
		key := strings.TrimSpace(line[:colon])
		val := stripYAMLInlineComment(strings.TrimSpace(line[colon+1:]))
		val = unquoteYAMLScalar(val)

		switch key {
		case "cpa_base_url":
			cfg.CPABaseURL = val
		case "api_key":
			cfg.APIKey = val
		case "endpoint":
			cfg.Endpoint = val
		case "default_model":
			cfg.DefaultModel = val
		case "default_reasoning_effort":
			cfg.DefaultReasoningEffort = val
		case "prompt":
			cfg.Prompt = val
		case "instructions":
			cfg.Instructions = val
		case "user_agent":
			cfg.UserAgent = val
		case "originator":
			cfg.Originator = val
		case "usage_user_agent":
			cfg.UsageUserAgent = val
		case "usage_originator":
			cfg.UsageOriginator = val
		case "timeout_seconds":
			if val == "" {
				continue
			}
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("config_yaml line %d: invalid timeout_seconds %q: %w", idx+1, val, err)
			}
			cfg.TimeoutSeconds = n
		case "auto_warmup_enabled":
			if val == "" {
				continue
			}
			b, err := strconv.ParseBool(strings.ToLower(val))
			if err != nil {
				return fmt.Errorf("config_yaml line %d: invalid auto_warmup_enabled %q: %w", idx+1, val, err)
			}
			cfg.AutoWarmupEnabled = b
		case "auto_warmup_delay_seconds":
			if val == "" {
				continue
			}
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("config_yaml line %d: invalid auto_warmup_delay_seconds %q: %w", idx+1, val, err)
			}
			cfg.AutoWarmupDelaySeconds = n
		case "auto_warmup_jitter_seconds":
			if val == "" {
				continue
			}
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("config_yaml line %d: invalid auto_warmup_jitter_seconds %q: %w", idx+1, val, err)
			}
			cfg.AutoWarmupJitterSeconds = n
		case "auto_warmup_scan_minutes":
			if val == "" {
				continue
			}
			n, err := strconv.Atoi(val)
			if err != nil {
				return fmt.Errorf("config_yaml line %d: invalid auto_warmup_scan_minutes %q: %w", idx+1, val, err)
			}
			cfg.AutoWarmupScanMinutes = n
		}
	}
	return nil
}

func stripYAMLInlineComment(val string) string {
	if val == "" {
		return ""
	}
	var quote byte
	for i := 0; i < len(val); i++ {
		ch := val[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(val) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || val[i-1] == ' ' || val[i-1] == '\t') {
			return strings.TrimSpace(val[:i])
		}
	}
	return strings.TrimSpace(val)
}

func unquoteYAMLScalar(val string) string {
	if len(val) >= 2 {
		if val[0] == '"' && val[len(val)-1] == '"' {
			if unquoted, err := strconv.Unquote(val); err == nil {
				return unquoted
			}
			return val[1 : len(val)-1]
		}
		if val[0] == '\'' && val[len(val)-1] == '\'' {
			return strings.ReplaceAll(val[1:len(val)-1], "''", "'")
		}
	}
	return val
}
