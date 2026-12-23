package abi

import (
	"encoding/json"
	"net/http"
	"net/url"
)

const (
	// ABIVersion matches CLIProxyAPI pluginabi.ABIVersion.
	ABIVersion uint32 = 1
	// SchemaVersion matches CLIProxyAPI pluginabi.SchemaVersion (v6+ preserves raw JSON management responses, v7+ honors omit_body, v15 targets CLIProxyAPI v8.1.29+).
	SchemaVersion uint32 = 15
)

// RPC method names matching github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi.
const (
	MethodPluginRegister    = "plugin.register"
	MethodPluginQuiesce     = "plugin.quiesce"
	MethodPluginReconfigure = "plugin.reconfigure"
	MethodPluginShutdown    = "plugin.shutdown"

	MethodManagementRegister = "management.register"
	MethodManagementHandle   = "management.handle"

	MethodRequestInterceptBefore = "request.intercept_before"
	MethodRequestInterceptAfter  = "request.intercept_after"

	MethodHostAuthList             = "host.auth.list"
	MethodHostAuthGet              = "host.auth.get"
	MethodHostAuthModels           = "host.auth.models"
	MethodHostHTTPDo               = "host.http.do"
	MethodHostRoutingResetCooldown = "host.routing.reset_cooldown"
	MethodHostLog                  = "host.log"
)

// Envelope is the top-level JSON wire wrapper exchanged across the C ABI.
type Envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *RPCError       `json:"error,omitempty"`
}

// RPCError matches CLIProxyAPI pluginabi.Error.
type RPCError struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	Retryable         bool   `json:"retryable,omitempty"`
	HTTPStatus        int    `json:"http_status,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	CredentialScoped  bool   `json:"credential_scoped,omitempty"`
}

// RegisterRequest is passed to plugin.register and plugin.reconfigure.
type RegisterRequest struct {
	ConfigYAML    []byte `json:"config_yaml,omitempty"`
	SchemaVersion uint32 `json:"schema_version,omitempty"`
}

// RegisterResponse is returned by plugin.register and plugin.reconfigure.
type RegisterResponse struct {
	SchemaVersion uint32       `json:"schema_version"`
	Metadata      Metadata     `json:"metadata"`
	Capabilities  Capabilities `json:"capabilities"`
}

// Metadata matches CLIProxyAPI pluginapi.Metadata (PascalCase wire keys).
type Metadata struct {
	Name             string
	Version          string
	Author           string
	GitHubRepository string
	Logo             string
	ConfigFields     []ConfigField
}

// ConfigField matches CLIProxyAPI pluginapi.ConfigField (PascalCase wire keys).
type ConfigField struct {
	Name        string
	Type        string
	Default     any
	EnumValues  []string
	Description string
}

// Capabilities declares which plugin interfaces CPA should wire up.
type Capabilities struct {
	ManagementAPI                   bool `json:"management_api,omitempty"`
	RequestInterceptor              bool `json:"request_interceptor,omitempty"`
	RequestInterceptorOmitBodyBefore bool `json:"request_interceptor_omit_body_before,omitempty"`
	RequestInterceptorOmitBodyAfter  bool `json:"request_interceptor_omit_body_after,omitempty"`
}

// ManagementRegistrationRequest matches CLIProxyAPI pluginapi.ManagementRegistrationRequest.
type ManagementRegistrationRequest struct {
	Plugin           Metadata
	BasePath         string
	ResourceBasePath string
}

// ManagementRegistrationResponse is returned by management.register.
type ManagementRegistrationResponse struct {
	Routes    []ManagementRoute `json:"routes,omitempty"`
	Resources []ResourceRoute   `json:"resources,omitempty"`
}

// ManagementRoute matches CLIProxyAPI pluginapi.ManagementRoute (PascalCase wire keys).
type ManagementRoute struct {
	Method      string
	Path        string
	Menu        string
	Description string
}

// ResourceRoute matches CLIProxyAPI pluginapi.ResourceRoute (PascalCase wire keys).
type ResourceRoute struct {
	Path        string
	Menu        string
	Description string
}

// ManagementRequest matches CLIProxyAPI pluginapi.ManagementRequest + host_callback_id.
type ManagementRequest struct {
	Method         string
	Path           string
	Headers        http.Header
	Query          url.Values
	Body           []byte
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// ManagementResponse matches CLIProxyAPI pluginapi.ManagementResponse (PascalCase wire keys).
type ManagementResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// RequestInterceptRequest matches CLIProxyAPI pluginapi.RequestInterceptRequest + host_callback_id.
type RequestInterceptRequest struct {
	RequestID      string
	TraceID        string
	SourceFormat   string
	ToFormat       string
	Model          string
	RequestedModel string
	Stream         bool
	Headers        http.Header
	Body           []byte
	CallerScope    string
	Metadata       map[string]any
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// RequestInterceptResponse matches CLIProxyAPI pluginapi.RequestInterceptResponse.
type RequestInterceptResponse struct {
	Path            string      `json:"path,omitempty"`
	Headers         http.Header `json:",omitempty"`
	Body            []byte      `json:",omitempty"`
	ClearHeaders    []string    `json:",omitempty"`
	Terminate       bool        `json:",omitempty"`
	TerminateScope  string      `json:",omitempty"`
	StatusCode      int         `json:",omitempty"`
	ResponseHeaders http.Header `json:",omitempty"`
	ResponseBody    []byte      `json:",omitempty"`
}

// HostAuthFileEntry matches CLIProxyAPI pluginapi.HostAuthFileEntry.
type HostAuthFileEntry struct {
	ID             string `json:"id,omitempty"`
	AuthIndex      string `json:"auth_index,omitempty"`
	Name           string `json:"name"`
	Type           string `json:"type,omitempty"`
	Provider       string `json:"provider,omitempty"`
	Label          string `json:"label,omitempty"`
	Status         string `json:"status,omitempty"`
	StatusMessage  string `json:"status_message,omitempty"`
	Disabled       bool   `json:"disabled,omitempty"`
	Unavailable    bool   `json:"unavailable,omitempty"`
	RuntimeOnly    bool   `json:"runtime_only,omitempty"`
	Source         string `json:"source,omitempty"`
	Path           string `json:"path,omitempty"`
	ModTime        string `json:"modtime,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`
	LastRefresh    string `json:"last_refresh,omitempty"`
	NextRetryAfter string `json:"next_retry_after,omitempty"`
	Email          string `json:"email,omitempty"`
	AccountType    string `json:"account_type,omitempty"`
	Account        string `json:"account,omitempty"`
	Note           string `json:"note,omitempty"`
}

// HostAuthListResponse is returned by host.auth.list.
type HostAuthListResponse struct {
	Files []HostAuthFileEntry `json:"files"`
}

// HostAuthModelsRequest is passed to host.auth.models.
type HostAuthModelsRequest struct {
	AuthIndex string `json:"auth_index,omitempty"`
}

// HostAuthModelsEntry is one credential entry in host.auth.models response.
type HostAuthModelsEntry struct {
	ID        string   `json:"id,omitempty"`
	AuthIndex string   `json:"auth_index,omitempty"`
	Provider  string   `json:"provider,omitempty"`
	Models    []string `json:"models,omitempty"`
}

// HostAuthModelsResponse is returned by host.auth.models.
type HostAuthModelsResponse struct {
	Credentials []HostAuthModelsEntry `json:"credentials"`
}

// HostAuthGetRequest is passed to host.auth.get.
type HostAuthGetRequest struct {
	AuthIndex string `json:"auth_index"`
}

// HostAuthGetResponse is returned by host.auth.get.
type HostAuthGetResponse struct {
	AuthIndex string          `json:"auth_index"`
	Name      string          `json:"name"`
	Path      string          `json:"path"`
	JSON      json.RawMessage `json:"json"`
}

// HostHTTPDoRequest is passed to host.http.do (lowercase snake_case wire keys).
type HostHTTPDoRequest struct {
	HostCallbackID string              `json:"host_callback_id,omitempty"`
	Method         string              `json:"method,omitempty"`
	URL            string              `json:"url,omitempty"`
	Headers        map[string][]string `json:"headers,omitempty"`
	Body           []byte              `json:"body,omitempty"`
}

// HostHTTPDoResponse is returned by host.http.do (PascalCase wire keys matching pluginapi.HTTPResponse).
type HostHTTPDoResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// HostRoutingResetCooldownRequest is passed to host.routing.reset_cooldown.
type HostRoutingResetCooldownRequest struct {
	AuthIndex string `json:"auth_index"`
}

// HostRoutingResetCooldownResponse is returned by host.routing.reset_cooldown.
type HostRoutingResetCooldownResponse struct {
	AuthIndex string   `json:"auth_index"`
	Models    []string `json:"models,omitempty"`
}

// HostLogRequest is passed to host.log (lowercase snake_case wire keys matching pluginhost.rpcHostLogRequest).
type HostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level,omitempty"`
	Message        string         `json:"message,omitempty"`
	Fields         map[string]any `json:"fields,omitempty"`
}
