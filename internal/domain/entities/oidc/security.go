package oidc

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ReplayPurpose isolates anti-replay namespaces by protocol verifier.
type ReplayPurpose string

const (
	ReplayPurposeClientAssertion ReplayPurpose = "client_assertion"
	ReplayPurposeDPoPAS          ReplayPurpose = "dpop_as"
	ReplayPurposeDPoPUserInfo    ReplayPurpose = "dpop_userinfo"
	ReplayPurposeDPoPManagement  ReplayPurpose = "dpop_management"
	ReplayPurposeHTTPSignature   ReplayPurpose = "http_signature"
)

// ReplayItem identifies one single-use credential identifier to consume atomically.
type ReplayItem struct {
	Purpose   ReplayPurpose
	ScopeKey  string
	TokenID   string
	ExpiresAt time.Time
}

// DPoPNonceRole distinguishes AS vs RS server-issued DPoP nonces.
type DPoPNonceRole string

const (
	DPoPNonceRoleAS DPoPNonceRole = "as"
	DPoPNonceRoleRS DPoPNonceRole = "rs"
)

var (
	ErrReplayDetected         = errors.New("replay detected")
	ErrPersistenceUnavailable = errors.New("security persistence unavailable")
	ErrIdempotencyConflict    = errors.New("idempotency key reused with different request content")
	// ErrIdempotencyTxAborted means a statement of the operation failed (e.g. a unique
	// violation) and PostgreSQL aborted the shared transaction, so the outcome cannot be recorded.
	ErrIdempotencyTxAborted = errors.New("idempotent operation transaction aborted")
)

// IdempotentResponse holds a stored response for a completed idempotent management mutation.
type IdempotentResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
}

// RequestTarget captures the trusted public HTTP target before route prefix stripping.
type RequestTarget struct {
	Method      string
	Scheme      string
	Authority   string
	EscapedPath string
	RawQuery    string
}

// PublicHTU returns the RFC 9449 §4.2 htu URI: scheme://authority + escaped path, without query or fragment.
func (t RequestTarget) PublicHTU() string {
	return strings.ToLower(t.Scheme) + "://" + strings.ToLower(t.Authority) + t.EscapedPath
}

type requestTargetKey struct{}

// WithRequestTarget attaches the trusted public RequestTarget to ctx.
func WithRequestTarget(ctx context.Context, target RequestTarget) context.Context {
	return context.WithValue(ctx, requestTargetKey{}, target)
}

// RequestTargetFromContext retrieves the trusted RequestTarget from ctx, if present.
func RequestTargetFromContext(ctx context.Context) (RequestTarget, bool) {
	t, ok := ctx.Value(requestTargetKey{}).(RequestTarget)
	return t, ok
}

type dpopJKTKey struct{}

// WithDPoPJKT carries a validated DPoP JWK thumbprint (base64url) across OIDC storage hooks.
func WithDPoPJKT(ctx context.Context, jkt string) context.Context {
	return context.WithValue(ctx, dpopJKTKey{}, jkt)
}

// DPoPJKTFromContext retrieves the validated DPoP JWK thumbprint from ctx.
func DPoPJKTFromContext(ctx context.Context) (string, bool) {
	jkt, ok := ctx.Value(dpopJKTKey{}).(string)
	return jkt, ok && jkt != ""
}

type loginBindingKey struct{}

// WithLoginBinding carries the SHA-256 hash of the login-binding cookie nonce across OIDC storage
// hooks, so CreateAuthRequest can persist it with the pending authorization request.
func WithLoginBinding(ctx context.Context, hash []byte) context.Context {
	return context.WithValue(ctx, loginBindingKey{}, hash)
}

// LoginBindingFromContext retrieves the login-binding hash from ctx, if present and non-empty.
func LoginBindingFromContext(ctx context.Context) ([]byte, bool) {
	h, ok := ctx.Value(loginBindingKey{}).([]byte)
	return h, ok && len(h) > 0
}
