package warmup

import (
	"net/http"
	"testing"
	"time"

	"cpa-auth-warmup/internal/abi"
)

func TestNonceStoreLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewNonceStore()
	store.now = func() time.Time { return now }

	nonce, err := store.Issue("auth-target", 30*time.Second)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if len(nonce) != 64 {
		t.Fatalf("expected 64-char hex nonce, got %d chars", len(nonce))
	}
	if store.Len() != 1 {
		t.Fatalf("expected 1 stored nonce, got %d", store.Len())
	}

	if d := store.Evaluate(nonce, "auth-target", "auth-other", "req-1"); d != DecisionSkipCredential {
		t.Fatalf("expected DecisionSkipCredential, got %v", d)
	}
	if d := store.Evaluate(nonce, "auth-wrong-target", "auth-target", "req-1"); d != DecisionPassthrough {
		t.Fatalf("expected DecisionPassthrough for mismatched target, got %v", d)
	}
	if d := store.Evaluate(nonce, "auth-target", "auth-target", "req-1"); d != DecisionAllowTarget {
		t.Fatalf("expected DecisionAllowTarget, got %v", d)
	}
	// Nonce stays tracked until Delete so post-target retries are blocked.
	if store.Len() != 1 {
		t.Fatalf("expected nonce to remain tracked until Delete, got len=%d", store.Len())
	}
	if d := store.Evaluate(nonce, "auth-target", "auth-fallback", "req-1"); d != DecisionBlockFailover {
		t.Fatalf("expected DecisionBlockFailover on retry with nonce, got %v", d)
	}
	if d := store.Evaluate("", "", "auth-fallback", "req-1"); d != DecisionBlockFailover {
		t.Fatalf("expected DecisionBlockFailover on retry matched by RequestID after headers cleared, got %v", d)
	}

	store.Delete(nonce)
	if store.Len() != 0 {
		t.Fatalf("expected 0 stored nonces after Delete, got %d", store.Len())
	}
	if d := store.Evaluate("", "", "auth-fallback", "req-1"); d != DecisionPassthrough {
		t.Fatalf("expected DecisionPassthrough after Delete, got %v", d)
	}

	expNonce, err := store.Issue("auth-exp", 10*time.Second)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	now = now.Add(11 * time.Second)
	if d := store.Evaluate(expNonce, "auth-exp", "auth-exp", "req-exp"); d != DecisionPassthrough {
		t.Fatalf("expected DecisionPassthrough for expired nonce, got %v", d)
	}
	if store.Len() != 0 {
		t.Fatalf("expected expired nonce to be purged, got len=%d", store.Len())
	}
}

func TestInterceptorNormalRequestPassthrough(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)

	resp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "normal-req-1",
		Headers: http.Header{
			"Authorization": []string{"Bearer sk-normal"},
		},
		Metadata: map[string]any{
			"selected_auth_index": "auth-1",
		},
	})

	if resp.Terminate {
		t.Fatal("normal request must not be terminated")
	}
	if len(resp.ClearHeaders) != 0 {
		t.Fatalf("normal request must not clear headers, got %v", resp.ClearHeaders)
	}
}

func TestInterceptorForgedHeadersPassthrough(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)

	for _, selected := range []string{"auth-target", "auth-other"} {
		resp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
			RequestID: "forged-req",
			Headers: http.Header{
				HeaderWarmupAuthIndex: []string{"auth-target"},
				HeaderWarmupNonce:     []string{"forged-nonce-value"},
			},
			Metadata: map[string]any{
				"selected_auth_index": selected,
			},
		})
		if resp.Terminate || len(resp.ClearHeaders) != 0 {
			t.Fatalf("forged nonce (selected=%s) must pass through untouched, got %+v", selected, resp)
		}
	}
}

func TestInterceptorMultiHopFailoverAndStripHeaders(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)

	nonce, err := store.Issue("auth-3", time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	defer store.Delete(nonce)

	headers := http.Header{
		HeaderWarmupAuthIndex: []string{"auth-3"},
		HeaderWarmupNonce:     []string{nonce},
	}

	// Non-target credentials must be rejected with TerminateScope="credential"
	// and keep the nonce active for subsequent candidates.
	for _, candidate := range []string{"auth-1", "auth-2"} {
		resp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
			RequestID: "req-multihop",
			Headers:   headers,
			Metadata: map[string]any{
				"selected_auth_index": candidate,
			},
		})
		if !resp.Terminate {
			t.Fatalf("expected Terminate=true for non-target %s", candidate)
		}
		if resp.TerminateScope != "credential" {
			t.Fatalf("expected TerminateScope=credential, got %q", resp.TerminateScope)
		}
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected StatusCode=503, got %d", resp.StatusCode)
		}
		if store.Len() != 1 {
			t.Fatalf("nonce must remain active during failover, got len=%d", store.Len())
		}
	}

	// Exact target credential match must allow execution and strip both headers.
	matchResp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-multihop",
		Headers:   headers,
		Metadata: map[string]any{
			"selected_auth_index": "auth-3",
		},
	})
	if matchResp.Terminate {
		t.Fatal("target match must not terminate request")
	}
	if len(matchResp.ClearHeaders) != 2 ||
		matchResp.ClearHeaders[0] != HeaderWarmupAuthIndex ||
		matchResp.ClearHeaders[1] != HeaderWarmupNonce {
		t.Fatalf("expected ClearHeaders=[%s %s], got %v", HeaderWarmupAuthIndex, HeaderWarmupNonce, matchResp.ClearHeaders)
	}

	// After Delete(nonce) (trigger finished), replaying the same nonce/RequestID behaves as passthrough.
	store.Delete(nonce)
	replayResp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-multihop",
		Headers:   headers,
		Metadata: map[string]any{
			"selected_auth_index": "auth-1",
		},
	})
	if replayResp.Terminate || len(replayResp.ClearHeaders) != 0 {
		t.Fatalf("after Delete, replayed nonce must pass through untouched, got %+v", replayResp)
	}
}

func TestInterceptorBlocksFailoverAfterTargetUpstreamError(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)

	nonce, err := store.Issue("auth-target", time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	defer store.Delete(nonce)

	origHeaders := http.Header{
		HeaderWarmupAuthIndex: []string{"auth-target"},
		HeaderWarmupNonce:     []string{nonce},
	}

	// Attempt 1: non-target credential -> credential-scoped skip.
	r1 := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-429-failover",
		Headers:   origHeaders.Clone(),
		Metadata:  map[string]any{"selected_auth_index": "auth-other-1"},
	})
	if !r1.Terminate || r1.TerminateScope != "credential" {
		t.Fatalf("attempt 1 expected credential-scoped terminate, got %+v", r1)
	}

	// Attempt 2: exact target credential -> allowed and headers stripped.
	r2 := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-429-failover",
		Headers:   origHeaders.Clone(),
		Metadata:  map[string]any{"selected_auth_index": "auth-target"},
	})
	if r2.Terminate || len(r2.ClearHeaders) != 2 {
		t.Fatalf("attempt 2 expected target allow with ClearHeaders, got %+v", r2)
	}

	// Simulate target upstream returning 429 and CPA retrying on a second credential.
	// Case A: CPA retains original headers on retry.
	r3WithHeaders := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-429-failover",
		Headers:   origHeaders.Clone(),
		Metadata:  map[string]any{"selected_auth_index": "auth-other-2"},
	})
	if !r3WithHeaders.Terminate || r3WithHeaders.TerminateScope != "" || r3WithHeaders.StatusCode != http.StatusBadGateway {
		t.Fatalf("attempt 3 (with headers) expected request-scoped 502 terminate, got %+v", r3WithHeaders)
	}

	// Case B: CPA carries cleared headers (no X-Warmup-*) on retry, matched by RequestID.
	r3ClearedHeaders := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-429-failover",
		Headers:   http.Header{"Authorization": []string{"Bearer sk-test"}},
		Metadata:  map[string]any{"selected_auth_index": "auth-other-3"},
	})
	if !r3ClearedHeaders.Terminate || r3ClearedHeaders.TerminateScope != "" || r3ClearedHeaders.StatusCode != http.StatusBadGateway {
		t.Fatalf("attempt 3 (cleared headers) expected request-scoped 502 terminate, got %+v", r3ClearedHeaders)
	}

	// Unrelated concurrent normal request must still pass through untouched.
	normal := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-unrelated-normal",
		Headers:   http.Header{"Authorization": []string{"Bearer sk-normal"}},
		Metadata:  map[string]any{"selected_auth_index": "auth-other-3"},
	})
	if normal.Terminate || len(normal.ClearHeaders) != 0 {
		t.Fatalf("unrelated normal request must not be affected, got %+v", normal)
	}
}

func TestInterceptorMismatchedTargetHeader(t *testing.T) {
	store := NewNonceStore()
	ic := NewInterceptor(store)

	nonce, err := store.Issue("auth-3", time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	defer store.Delete(nonce)

	resp := ic.HandleAfterAuth(abi.RequestInterceptRequest{
		RequestID: "req-mismatch",
		Headers: http.Header{
			HeaderWarmupAuthIndex: []string{"auth-2"},
			HeaderWarmupNonce:     []string{nonce},
		},
		Metadata: map[string]any{
			"selected_auth_index": "auth-1",
		},
	})
	if resp.Terminate || len(resp.ClearHeaders) != 0 {
		t.Fatalf("mismatched target header must pass through untouched, got %+v", resp)
	}
	if store.Len() != 1 {
		t.Fatalf("original nonce should remain untouched, got len=%d", store.Len())
	}
}

func TestInterceptorBeforeAuthNoOp(t *testing.T) {
	ic := NewInterceptor(NewNonceStore())
	resp := ic.HandleBeforeAuth(abi.RequestInterceptRequest{})
	if resp.Terminate || len(resp.ClearHeaders) != 0 || len(resp.Body) != 0 {
		t.Fatalf("expected empty response from HandleBeforeAuth, got %+v", resp)
	}
}

func TestNonceStoreConsume(t *testing.T) {
	store := NewNonceStore()

	if got := store.Consume(""); got != (NonceOutcome{}) {
		t.Fatalf("expected zero outcome for empty nonce, got %+v", got)
	}
	if got := store.Consume("unknown"); got != (NonceOutcome{}) {
		t.Fatalf("expected zero outcome for unknown nonce, got %+v", got)
	}

	// Skip-only nonce (target never reached).
	skipNonce, err := store.Issue("auth-target", time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if d := store.Evaluate(skipNonce, "auth-target", "auth-1", "req-skip"); d != DecisionSkipCredential {
		t.Fatalf("expected skip, got %v", d)
	}
	if d := store.Evaluate(skipNonce, "auth-wrong", "auth-1", "req-skip"); d != DecisionPassthrough {
		t.Fatalf("expected passthrough on mismatched target, got %v", d)
	}
	skipOutcome := store.Consume(skipNonce)
	if skipOutcome.Matched || skipOutcome.BlockedFailover || skipOutcome.SkipCount != 1 {
		t.Fatalf("unexpected skip-only outcome: %+v", skipOutcome)
	}
	if store.Len() != 0 {
		t.Fatalf("expected store empty after Consume, got %d", store.Len())
	}

	// Matched + blocked failover via matchedByReqID (stripped headers).
	nonce, err := store.Issue("auth-target", time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	store.Evaluate(nonce, "auth-target", "auth-a", "req-1")
	store.Evaluate(nonce, "auth-target", "auth-b", "req-1")
	if d := store.Evaluate(nonce, "auth-target", "auth-target", "req-1"); d != DecisionAllowTarget {
		t.Fatalf("expected allow, got %v", d)
	}
	if d := store.Evaluate("", "", "auth-c", "req-1"); d != DecisionBlockFailover {
		t.Fatalf("expected block failover via RequestID, got %v", d)
	}
	outcome := store.Consume(nonce)
	if !outcome.Matched || !outcome.BlockedFailover || outcome.SkipCount != 2 {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
	if store.Len() != 0 {
		t.Fatalf("expected store empty after Consume, got %d", store.Len())
	}
	if d := store.Evaluate("", "", "auth-d", "req-1"); d != DecisionPassthrough {
		t.Fatalf("expected RequestID mapping removed after Consume, got %v", d)
	}
	// Repeated Consume and Delete are idempotent.
	if second := store.Consume(nonce); second != (NonceOutcome{}) {
		t.Fatalf("expected zero outcome on second Consume, got %+v", second)
	}
	store.Delete(nonce)
	store.Delete(nonce)

	// Matched + blocked failover via nonce with empty RequestID.
	nonce2, err := store.Issue("auth-target", time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if d := store.Evaluate(nonce2, "auth-target", "auth-target", ""); d != DecisionAllowTarget {
		t.Fatalf("expected allow, got %v", d)
	}
	if d := store.Evaluate(nonce2, "auth-target", "auth-other", ""); d != DecisionBlockFailover {
		t.Fatalf("expected block failover via matched nonce, got %v", d)
	}
	outcome2 := store.Consume(nonce2)
	if !outcome2.Matched || !outcome2.BlockedFailover || outcome2.SkipCount != 0 {
		t.Fatalf("unexpected outcome2: %+v", outcome2)
	}
}
