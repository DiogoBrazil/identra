package outbound

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
	"uuid"
)

// ErrRateLimitUnavailable indicates a fail-closed shared rate-limit store could not be reached.
// Callers must map this to HTTP 503 Service Unavailable (distinct from HTTP 429 Too Many Requests).
var ErrRateLimitUnavailable = errors.New("rate limit store unavailable")

// RateLimitPolicy identifies a bounded, low-cardinality rate-limiting policy.
type RateLimitPolicy string

const (
	PolicyAuthLoginVolume        RateLimitPolicy = "auth.login.volume"
	PolicyAuthLoginFail          RateLimitPolicy = "auth.login.fail"
	PolicyAuthLoginFailUser      RateLimitPolicy = "auth.login.fail_user"
	PolicyAuthRegister           RateLimitPolicy = "auth.register"
	PolicyAuthRecoveryRequest    RateLimitPolicy = "auth.recovery.request"
	PolicyAuthRecoveryUser       RateLimitPolicy = "auth.recovery.user"
	PolicyAuthRecoveryComplete   RateLimitPolicy = "auth.recovery.complete"
	PolicyAuthVerifyResend       RateLimitPolicy = "auth.verify.resend"
	PolicyAuthVerifyResendPublic RateLimitPolicy = "auth.verify.resend_public"
	PolicyAuthVerifyComplete     RateLimitPolicy = "auth.verify.complete"
	PolicyAuthEmailChangeRequest RateLimitPolicy = "auth.email_change.request"
	PolicyAuthEmailChangeResend  RateLimitPolicy = "auth.email_change.resend"
	PolicyAuthMFAVerify          RateLimitPolicy = "auth.mfa.verify"
	PolicyAuthAccountReauth      RateLimitPolicy = "auth.account.reauth"
	PolicyAuthAccountOps         RateLimitPolicy = "auth.account.ops"

	PolicyOIDCAuthorize  RateLimitPolicy = "oidc.authorize"
	PolicyOIDCToken      RateLimitPolicy = "oidc.token"
	PolicyOIDCIntrospect RateLimitPolicy = "oidc.introspect"
	PolicyOIDCRevoke     RateLimitPolicy = "oidc.revoke"
	PolicyOIDCUserInfo   RateLimitPolicy = "oidc.userinfo"

	PolicyManagementRead  RateLimitPolicy = "mgmt.read"
	PolicyManagementWrite RateLimitPolicy = "mgmt.write"

	PolicyAdminLoginVolume RateLimitPolicy = "admin.login.volume"
	PolicyAdminLoginFail   RateLimitPolicy = "admin.login.fail"
	PolicyAdminMFAVerify   RateLimitPolicy = "admin.mfa.verify"
	PolicyAdminAPIRead     RateLimitPolicy = "admin.api.read"
	PolicyAdminAPIWrite    RateLimitPolicy = "admin.api.write"
	PolicyAdminUnauth      RateLimitPolicy = "admin.unauth"

	PolicyPublicRead RateLimitPolicy = "public.read"
)

// Standard dimension identifiers used across policies.
const (
	DimIPPrefix = "ip_prefix"
	DimIPID     = "ip_id"
	DimID       = "id"
	DimUser     = "user"
	DimEmail    = "email"
	DimSession  = "session"
	DimClient   = "client"
	DimSub      = "sub"
	DimAdmin    = "admin"
)

// RateLimitSubject names one contextual bucket dimension evaluated under a policy.
// Raw values are hashed (HMAC-SHA256) inside the outbound adapter and never stored in plaintext.
type RateLimitSubject struct {
	Dimension string
	Key       string
}

// RateLimitDecision captures the outcome of a rate-limit evaluation.
type RateLimitDecision struct {
	Allowed    bool
	Limit      int
	Remaining  int
	RetryAfter time.Duration
	Dimension  string // dimension that rejected the request (empty when Allowed)
}

// RateLimiter enforces contextual, multi-dimensional Token Bucket / GCRA policies.
type RateLimiter interface {
	// Allow atomically evaluates and consumes 1 token across all provided subjects for policy.
	// If any subject lacks capacity, no tokens are consumed on any subject and Allowed is false.
	// Returns ErrRateLimitUnavailable when a fail-closed shared store fails.
	Allow(ctx context.Context, policy RateLimitPolicy, realmID uuid.UUID, subjects ...RateLimitSubject) (RateLimitDecision, error)

	// Refund restores up to 1 token to each provided subject (clamped to bucket capacity).
	// Used after successful credential verification so legitimate logins incur zero net failure cost
	// while still preventing concurrent bursts before verification finishes.
	Refund(ctx context.Context, policy RateLimitPolicy, realmID uuid.UUID, subjects ...RateLimitSubject) error
}

// RateLimitLease represents a single consumed rate-limit reservation that can be refunded
// at most once (idempotent under duplicate or concurrent calls, and nil-safe on denials).
type RateLimitLease struct {
	refunded atomic.Bool
	limiter  RateLimiter
	policy   RateLimitPolicy
	realmID  uuid.UUID
	subjects []RateLimitSubject
}

// AcquireRateLimit evaluates and consumes 1 token across subjects, returning a single-use
// RateLimitLease only when Allowed is true and limiter is non-nil.
func AcquireRateLimit(ctx context.Context, limiter RateLimiter, policy RateLimitPolicy, realmID uuid.UUID, subjects ...RateLimitSubject) (RateLimitDecision, *RateLimitLease, error) {
	if limiter == nil {
		return RateLimitDecision{Allowed: true}, nil, nil
	}
	dec, err := limiter.Allow(ctx, policy, realmID, subjects...)
	if err != nil || !dec.Allowed {
		return dec, nil, err
	}
	copied := make([]RateLimitSubject, len(subjects))
	copy(copied, subjects)
	return dec, &RateLimitLease{
		limiter:  limiter,
		policy:   policy,
		realmID:  realmID,
		subjects: copied,
	}, nil
}

// Refund releases the consumed reservation at most once. Repeated, concurrent, or nil-lease
// invocations are safe no-ops and never restore extra tokens.
func (l *RateLimitLease) Refund(ctx context.Context) error {
	if l == nil || l.limiter == nil || len(l.subjects) == 0 {
		return nil
	}
	if !l.refunded.CompareAndSwap(false, true) {
		return nil
	}
	return l.limiter.Refund(ctx, l.policy, l.realmID, l.subjects...)
}
