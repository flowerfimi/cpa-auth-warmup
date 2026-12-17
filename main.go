package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);

static const cliproxy_host_api* stored_host;

static void store_host_api(const cliproxy_host_api* host) {
	stored_host = host;
}

static int call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	if (stored_host == NULL || stored_host->call == NULL) {
		return 1;
	}
	return stored_host->call(stored_host->host_ctx, method, request, request_len, response);
}

static void free_host_buffer(void* ptr, size_t len) {
	if (stored_host != NULL && stored_host->free_buffer != NULL && ptr != NULL) {
		stored_host->free_buffer(ptr, len);
	}
}

static void fill_plugin_api(cliproxy_plugin_api* plugin, uint32_t abi_version) {
	plugin->abi_version = abi_version;
	plugin->call = cliproxyPluginCall;
	plugin->free_buffer = cliproxyPluginFree;
	plugin->shutdown = cliproxyPluginShutdown;
}
*/
import "C"

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"cpa-auth-warmup/internal/abi"
	"cpa-auth-warmup/internal/warmup"
)

//go:embed assets/logo.svg
var pluginLogoSVG []byte

type cgoHostAuthClient struct{}

func (cgoHostAuthClient) ListAuthFiles() ([]abi.HostAuthFileEntry, error) {
	var resp abi.HostAuthListResponse
	if err := callHostJSON(abi.MethodHostAuthList, struct{}{}, &resp); err != nil {
		return nil, err
	}
	return resp.Files, nil
}

func (cgoHostAuthClient) ListAuthModels() ([]abi.HostAuthModelsEntry, error) {
	var resp abi.HostAuthModelsResponse
	if err := callHostJSON(abi.MethodHostAuthModels, abi.HostAuthModelsRequest{}, &resp); err != nil {
		return nil, err
	}
	return resp.Credentials, nil
}

func (cgoHostAuthClient) GetAuthFile(authIndex string) (abi.HostAuthGetResponse, error) {
	var resp abi.HostAuthGetResponse
	if err := callHostJSON(abi.MethodHostAuthGet, abi.HostAuthGetRequest{AuthIndex: authIndex}, &resp); err != nil {
		return abi.HostAuthGetResponse{}, err
	}
	return resp, nil
}

func (cgoHostAuthClient) DoHostHTTP(req abi.HostHTTPDoRequest) (abi.HostHTTPDoResponse, error) {
	var resp abi.HostHTTPDoResponse
	if err := callHostJSON(abi.MethodHostHTTPDo, req, &resp); err != nil {
		return abi.HostHTTPDoResponse{}, err
	}
	return resp, nil
}

func (cgoHostAuthClient) ResetCooldown(authIndex string) error {
	var resp abi.HostRoutingResetCooldownResponse
	return callHostJSON(abi.MethodHostRoutingResetCooldown, abi.HostRoutingResetCooldownRequest{AuthIndex: authIndex}, &resp)
}

func (cgoHostAuthClient) Log(level, message string, fields map[string]any) {
	_ = callHostJSON(abi.MethodHostLog, abi.HostLogRequest{
		Level:   level,
		Message: message,
		Fields:  fields,
	}, nil)
}

var (
	runtimeOnce sync.Once
	nonceStore  *warmup.NonceStore
	interceptor *warmup.Interceptor
	handler     *warmup.Handler
	scheduler   *warmup.Scheduler
)

func ensureRuntime() {
	runtimeOnce.Do(func() {
		hostClient := cgoHostAuthClient{}
		cfg := warmup.DefaultConfig()
		nonceStore = warmup.NewNonceStore()
		interceptor = warmup.NewInterceptor(nonceStore)
		handler = warmup.NewHandler(cfg, nonceStore, hostClient)
		scheduler = warmup.NewScheduler(cfg, hostClient, hostClient, handler.Trigger)
		scheduler.SetLogger(hostClient.Log)
		handler.SetScheduler(scheduler)
	})
}

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	ensureRuntime()
	C.store_host_api(host)
	C.fill_plugin_api(plugin, C.uint32_t(abi.ABIVersion))
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) C.int {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeResponse(response, errorEnvelope("invalid_method", "method is required"))
		return 1
	}

	ensureRuntime()

	var requestBytes []byte
	if request != nil && requestLen > 0 {
		requestBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}

	raw, err := handleMethod(C.GoString(method), requestBytes)
	if err != nil {
		writeResponse(response, errorEnvelope("plugin_error", err.Error()))
		return 1
	}
	writeResponse(response, raw)
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, len C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
	_ = len
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	if scheduler != nil {
		scheduler.Stop()
	}
}

func handleMethod(method string, requestBytes []byte) ([]byte, error) {
	switch method {
	case abi.MethodPluginRegister:
		cfg, err := parseRegisterConfig(method, requestBytes)
		if err != nil {
			return nil, err
		}
		handler.UpdateConfig(cfg)
		scheduler.ApplyConfig(cfg)
		return registerOKResponse()

	case abi.MethodPluginReconfigure:
		cfg, err := parseRegisterConfig(method, requestBytes)
		if err != nil {
			return nil, err
		}
		handler.UpdateConfig(cfg)
		scheduler.Reconfigure(cfg)
		return registerOKResponse()

	case abi.MethodPluginQuiesce:
		if scheduler != nil {
			scheduler.Pause()
		}
		return okEnvelope(struct{}{})

	case abi.MethodPluginShutdown:
		if scheduler != nil {
			scheduler.Stop()
		}
		return okEnvelope(struct{}{})

	case abi.MethodManagementRegister:
		return okEnvelope(handler.RegisterManagement())

	case abi.MethodManagementHandle:
		var req abi.ManagementRequest
		if len(requestBytes) > 0 {
			if err := json.Unmarshal(requestBytes, &req); err != nil {
				return nil, fmt.Errorf("decode %s: %w", method, err)
			}
		}
		return okEnvelope(handler.HandleManagement(req))

	case abi.MethodRequestInterceptBefore:
		return okEnvelope(interceptor.HandleBeforeAuth(abi.RequestInterceptRequest{}))

	case abi.MethodRequestInterceptAfter:
		var req abi.RequestInterceptRequest
		if len(requestBytes) > 0 {
			if err := json.Unmarshal(requestBytes, &req); err != nil {
				return nil, fmt.Errorf("decode %s: %w", method, err)
			}
		}
		return okEnvelope(interceptor.HandleAfterAuth(req))

	default:
		return errorEnvelope("unknown_method", "unknown method: "+method), nil
	}
}

func parseRegisterConfig(method string, requestBytes []byte) (warmup.Config, error) {
	var req abi.RegisterRequest
	if len(requestBytes) > 0 {
		if err := json.Unmarshal(requestBytes, &req); err != nil {
			return warmup.Config{}, fmt.Errorf("decode %s: %w", method, err)
		}
	}
	cfg, err := warmup.ParseConfigYAML(req.ConfigYAML)
	if err != nil {
		return warmup.Config{}, fmt.Errorf("parse config_yaml: %w", err)
	}
	return cfg, nil
}

func registerOKResponse() ([]byte, error) {
	return okEnvelope(abi.RegisterResponse{
		SchemaVersion: abi.SchemaVersion,
		Metadata:      pluginMetadata(),
		Capabilities: abi.Capabilities{
			ManagementAPI:                    true,
			RequestInterceptor:               true,
			RequestInterceptorOmitBodyBefore: true,
			RequestInterceptorOmitBodyAfter:  true,
		},
	})
}

func pluginMetadata() abi.Metadata {
	return abi.Metadata{
		Name:             warmup.PluginID,
		Version:          warmup.PluginVersion,
		Author:           "flowerfimi",
		GitHubRepository: "https://github.com/flowerfimi/cpa-auth-warmup",
		Logo:             "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(pluginLogoSVG),
		ConfigFields:     warmup.ConfigFields(),
	}
}

func okEnvelope(result any) ([]byte, error) {
	rawResult, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(abi.Envelope{
		OK:     true,
		Result: rawResult,
	})
}

func errorEnvelope(code, message string) []byte {
	raw, _ := json.Marshal(abi.Envelope{
		OK: false,
		Error: &abi.RPCError{
			Code:    code,
			Message: message,
		},
	})
	return raw
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}

func callHostJSON(method string, payload any, out any) error {
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal %s request: %w", method, err)
	}

	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	var reqPtr *C.uint8_t
	if len(rawReq) > 0 {
		reqPtr = (*C.uint8_t)(C.CBytes(rawReq))
		defer C.free(unsafe.Pointer(reqPtr))
	}

	var respBuf C.cliproxy_buffer
	rc := C.call_host_api(cMethod, reqPtr, C.size_t(len(rawReq)), &respBuf)
	if respBuf.ptr != nil {
		defer C.free_host_buffer(respBuf.ptr, respBuf.len)
	}

	var rawResp []byte
	if respBuf.ptr != nil && respBuf.len > 0 {
		rawResp = C.GoBytes(respBuf.ptr, C.int(respBuf.len))
	}

	if len(rawResp) == 0 {
		if rc != 0 {
			return fmt.Errorf("host callback %s failed with status %d", method, int(rc))
		}
		return errors.New("empty response from host callback " + method)
	}

	var env abi.Envelope
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return fmt.Errorf("decode %s envelope: %w", method, err)
	}
	if !env.OK {
		if env.Error != nil {
			return fmt.Errorf("%s: %s", env.Error.Code, env.Error.Message)
		}
		return fmt.Errorf("host callback %s returned ok=false", method)
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("decode %s result: %w", method, err)
		}
	}
	return nil
}
