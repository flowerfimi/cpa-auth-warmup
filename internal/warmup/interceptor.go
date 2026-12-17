package warmup

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"cpa-auth-warmup/internal/abi"
)

const (
	metadataSelectedAuthIndexKey = "selected_auth_index"
	terminateScopeCredential     = "credential"
)

// InterceptDecision represents the action HandleAfterAuth should take.
type InterceptDecision int

const (
	// DecisionPassthrough leaves normal or unauthorized requests untouched.
	DecisionPassthrough InterceptDecision = iota
	// DecisionSkipCredential rejects a non-target credential without upstream I/O or cooldown.
	DecisionSkipCredential
	// DecisionAllowTarget permits the exact target credential once and strips internal headers.
	DecisionAllowTarget
	// DecisionBlockFailover terminates the whole request if CPA retries after the target already ran.
	DecisionBlockFailover
)

// NonceOutcome summarizes routing decisions recorded for a warmup nonce before completion.
type NonceOutcome struct {
	Matched         bool
	BlockedFailover bool
	SkipCount       int
}

type nonceEntry struct {
	targetAuthIndex string
	expiresAt       time.Time
	matched         bool
	blockedFailover bool
	skipCount       int
	requestID       string
}

// NonceStore keeps per-request, one-time in-memory nonces bound to a target auth_index.
// Entries stay alive until Delete(nonce) is called (via defer in Handler.handleTrigger)
// or TTL expiration, so post-target retries/failovers are deterministically blocked.
type NonceStore struct {
	mu             sync.Mutex
	entries        map[string]*nonceEntry
	matchedByReqID map[string]string
	now            func() time.Time
}

// NewNonceStore creates an empty NonceStore using the system clock.
func NewNonceStore() *NonceStore {
	return &NonceStore{
		entries:        make(map[string]*nonceEntry),
		matchedByReqID: make(map[string]string),
		now:            time.Now,
	}
}

// Issue creates and registers a new cryptographically random nonce for targetAuthIndex.
func (s *NonceStore) Issue(targetAuthIndex string, ttl time.Duration) (string, error) {
	target := strings.TrimSpace(targetAuthIndex)
	if target == "" {
		return "", errors.New("target auth_index is required")
	}
	if ttl <= 0 {
		ttl = DefaultTimeoutSeconds * time.Second
	}

	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(buf[:])

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)
	s.entries[nonce] = &nonceEntry{
		targetAuthIndex: target,
		expiresAt:       now.Add(ttl),
	}
	return nonce, nil
}

// Evaluate atomically decides how request.intercept_after should handle a candidate credential.
func (s *NonceStore) Evaluate(nonce, targetAuthIndex, selectedAuthIndex, requestID string) InterceptDecision {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()

	// Catch post-target retries even if CPA already stripped X-Warmup-* headers on the matched attempt.
	if requestID != "" {
		if matchedNonce, ok := s.matchedByReqID[requestID]; ok {
			if entry, exists := s.entries[matchedNonce]; exists && now.Before(entry.expiresAt) {
				entry.blockedFailover = true
				return DecisionBlockFailover
			}
			delete(s.matchedByReqID, requestID)
		}
	}

	if nonce == "" || targetAuthIndex == "" {
		return DecisionPassthrough
	}

	entry, ok := s.entries[nonce]
	if !ok {
		return DecisionPassthrough
	}
	if !now.Before(entry.expiresAt) {
		s.deleteLocked(nonce)
		return DecisionPassthrough
	}
	if !constantTimeEquals(entry.targetAuthIndex, targetAuthIndex) {
		return DecisionPassthrough
	}

	// Once the target credential has been allowed, block any subsequent retry/failover attempt.
	if entry.matched {
		entry.blockedFailover = true
		return DecisionBlockFailover
	}

	if selectedAuthIndex == targetAuthIndex {
		entry.matched = true
		if requestID != "" {
			entry.requestID = requestID
			s.matchedByReqID[requestID] = nonce
		}
		return DecisionAllowTarget
	}

	entry.skipCount++
	return DecisionSkipCredential
}

// Consume atomically returns the recorded outcome for nonce and removes the nonce
// along with any tracked requestID mapping. Subsequent Delete calls are no-ops.
func (s *NonceStore) Consume(nonce string) NonceOutcome {
	if nonce == "" {
		return NonceOutcome{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[nonce]
	if !ok {
		return NonceOutcome{}
	}
	outcome := NonceOutcome{
		Matched:         entry.matched,
		BlockedFailover: entry.blockedFailover,
		SkipCount:       entry.skipCount,
	}
	s.deleteLocked(nonce)
	return outcome
}

// Delete removes a nonce and any tracked requestID mapping.
func (s *NonceStore) Delete(nonce string) {
	if nonce == "" {
		return
	}
	s.mu.Lock()
	s.deleteLocked(nonce)
	s.mu.Unlock()
}

// Len returns the current number of stored nonces (useful for tests).
func (s *NonceStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *NonceStore) deleteLocked(nonce string) {
	if entry, ok := s.entries[nonce]; ok {
		if entry.requestID != "" {
			delete(s.matchedByReqID, entry.requestID)
		}
		delete(s.entries, nonce)
	}
}

func (s *NonceStore) purgeExpiredLocked(now time.Time) {
	for k, v := range s.entries {
		if !now.Before(v.expiresAt) {
			s.deleteLocked(k)
		}
	}
}

func constantTimeEquals(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Interceptor enforces exact auth_index routing for authorized warmup requests
// while leaving all normal traffic completely untouched.
type Interceptor struct {
	store *NonceStore
}

// NewInterceptor builds a request interceptor backed by the shared NonceStore.
func NewInterceptor(store *NonceStore) *Interceptor {
	return &Interceptor{store: store}
}

// HandleBeforeAuth is a no-op so normal traffic passes through without modification.
func (i *Interceptor) HandleBeforeAuth(_ abi.RequestInterceptRequest) abi.RequestInterceptResponse {
	return abi.RequestInterceptResponse{}
}

// HandleAfterAuth inspects request.intercept_after calls:
//   - Requests without a valid in-memory nonce (and not belonging to an already-matched warmup RequestID)
//     pass through untouched.
//   - Authorized warmup requests where selected_auth_index != target terminate with
//     TerminateScope="credential" so CPA skips the credential without upstream I/O or cooldown.
//   - Authorized warmup requests where selected_auth_index == target mark the nonce as matched
//     (recording RequestID) and strip X-Warmup-Auth-Index and X-Warmup-Nonce before CPA's native executor runs.
//   - Any subsequent retry/failover after the target credential already ran is terminated at request scope
//     (TerminateScope="") so upstream calls never leak to non-target credentials.
func (i *Interceptor) HandleAfterAuth(req abi.RequestInterceptRequest) abi.RequestInterceptResponse {
	if i == nil || i.store == nil {
		return abi.RequestInterceptResponse{}
	}

	var nonce, target string
	if len(req.Headers) > 0 {
		nonce = strings.TrimSpace(req.Headers.Get(HeaderWarmupNonce))
		target = strings.TrimSpace(req.Headers.Get(HeaderWarmupAuthIndex))
	}
	selected := extractSelectedAuthIndex(req.Metadata)
	requestID := strings.TrimSpace(req.RequestID)

	switch i.store.Evaluate(nonce, target, selected, requestID) {
	case DecisionAllowTarget:
		return abi.RequestInterceptResponse{
			ClearHeaders: []string{HeaderWarmupAuthIndex, HeaderWarmupNonce},
		}

	case DecisionSkipCredential:
		return abi.RequestInterceptResponse{
			Terminate:      true,
			TerminateScope: terminateScopeCredential,
			StatusCode:     http.StatusServiceUnavailable,
			ResponseHeaders: http.Header{
				"Content-Type": []string{"application/json; charset=utf-8"},
			},
			ResponseBody: []byte(`{"error":{"message":"target auth_index not reached; check max-retry-credentials or auth status"}}`),
		}

	case DecisionBlockFailover:
		return abi.RequestInterceptResponse{
			Terminate:      true,
			TerminateScope: "",
			StatusCode:     http.StatusBadGateway,
			ResponseHeaders: http.Header{
				"Content-Type": []string{"application/json; charset=utf-8"},
			},
			ResponseBody: []byte(`{"error":{"message":"upstream failed (failover blocked)"}}`),
		}

	default:
		return abi.RequestInterceptResponse{}
	}
}

func extractSelectedAuthIndex(metadata map[string]any) string {
	if len(metadata) == 0 {
		return ""
	}
	raw, ok := metadata[metadataSelectedAuthIndexKey]
	if !ok || raw == nil {
		return ""
	}
	s, ok := raw.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}
