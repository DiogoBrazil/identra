// Package ratelimit implements Identra's hybrid Token Bucket / GCRA rate limiter
// using golang.org/x/time/rate for sharded in-memory limits and PostgreSQL for shared critical state.
package ratelimit

import (
	"fmt"
	"math"
	"time"

	"golang.org/x/time/rate"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

// Scope selects whether a policy is enforced locally in memory or globally via PostgreSQL.
type Scope string

const (
	ScopeLocal  Scope = "local"
	ScopeGlobal Scope = "global"
)

// Rule defines a Token Bucket policy for a single dimension.
// Rate is tokens replenished per second; Burst is the maximum immediate capacity.
type Rule struct {
	Rate  rate.Limit
	Burst int
}

// EmissionInterval returns the GCRA emission interval T = 1 / Rate.
func (r Rule) EmissionInterval() time.Duration {
	if r.Rate <= 0 {
		return 0
	}
	ns := float64(time.Second) / float64(r.Rate)
	if ns < 1 {
		return time.Nanosecond
	}
	if ns > float64(math.MaxInt64) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(math.Round(ns))
}

// FullRecoveryDuration returns how long an empty bucket needs to completely refill to Burst.
func (r Rule) FullRecoveryDuration() time.Duration {
	if r.Rate <= 0 || r.Burst <= 0 {
		return 0
	}
	ns := (float64(r.Burst) / float64(r.Rate)) * float64(time.Second)
	if ns > float64(math.MaxInt64) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(math.Ceil(ns))
}

// PolicySpec groups the storage scope and per-dimension Token Bucket rules for one operation.
type PolicySpec struct {
	Scope Scope
	Rules map[string]Rule
}

// Catalog holds the centralized, validated set of rate-limiting policies.
type Catalog struct {
	Policies map[outbound.RateLimitPolicy]PolicySpec
}

// DefaultCatalog returns Identra's production-calibrated Token Bucket policy matrix.
// IP-based limits are intentionally generous to serve as a safety net without penalizing
// legitimate offices or CGNAT users; individualized keys (ip_id, user, client, session, admin, sub)
// enforce the fine-grained security and fairness budgets.
func DefaultCatalog() Catalog {
	perMin := func(n float64) rate.Limit { return rate.Limit(n / 60.0) }
	perSec := func(n float64) rate.Limit { return rate.Limit(n) }

	return Catalog{
		Policies: map[outbound.RateLimitPolicy]PolicySpec{
			// --- End-user authentication & account security ---
			outbound.PolicyAuthLoginVolume: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(4), Burst: 120}, // 240/min, burst 120 for office/CGNAT peaks
				},
			},
			outbound.PolicyAuthLoginFail: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimIPID: {Rate: perMin(1), Burst: 5},  // 5 rapid fails per (IP, id), +1/60s
					outbound.DimID:   {Rate: perMin(2), Burst: 20}, // distributed cap, +1/30s (anti-DoS & anti-botnet)
				},
			},
			outbound.PolicyAuthLoginFailUser: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser: {Rate: perMin(2), Burst: 20}, // canonical user_id (defeats email+cpf+phone rotation)
				},
			},
			outbound.PolicyAuthRegister: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perMin(1), Burst: 10},  // 10 burst, +1/60s per IP prefix
					outbound.DimEmail:    {Rate: perMin(0.2), Burst: 3}, // 3 burst, +1/5m per e-mail
				},
			},
			outbound.PolicyAuthRecoveryRequest: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perMin(2), Burst: 15},  // generous for NAT
					outbound.DimID:       {Rate: perMin(0.2), Burst: 3}, // max 3 e-mails burst, +1/5m per target
				},
			},
			outbound.PolicyAuthRecoveryUser: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser: {Rate: perMin(0.2), Burst: 3}, // canonical user_id cap for SMTP delivery
				},
			},
			outbound.PolicyAuthRecoveryComplete: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perMin(15), Burst: 20},
				},
			},
			outbound.PolicyAuthVerifyResend: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser:     {Rate: perMin(0.2), Burst: 3}, // max 3 e-mails burst, +1/5m
					outbound.DimIPPrefix: {Rate: perMin(2), Burst: 20},
				},
			},
			outbound.PolicyAuthVerifyResendPublic: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perMin(2), Burst: 15},  // generous for office NAT
					outbound.DimID:       {Rate: perMin(0.2), Burst: 3}, // max 3 burst, +1/5m per identifier
				},
			},
			outbound.PolicyAuthVerifyComplete: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perMin(15), Burst: 20},
				},
			},
			outbound.PolicyAuthEmailChangeRequest: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser:     {Rate: perMin(0.2), Burst: 3},   // max 3 requests burst, +1/5m per user
					outbound.DimIPPrefix: {Rate: perMin(0.67), Burst: 10}, // 10 burst, ~10/15m per IP prefix
				},
			},
			outbound.PolicyAuthEmailChangeResend: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser:     {Rate: perMin(1), Burst: 3},     // max 3 resends burst, +1/min (plus 60s server cooldown)
					outbound.DimIPPrefix: {Rate: perMin(0.67), Burst: 10}, // 10 burst per IP prefix
				},
			},
			outbound.PolicyAuthMFAVerify: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser:     {Rate: perMin(1), Burst: 5},  // strict 5 attempts, +1/60s per user
					outbound.DimIPPrefix: {Rate: perSec(1), Burst: 60}, // 60 burst, 1/s for office NAT MFA wave
				},
			},
			outbound.PolicyAuthAccountReauth: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimUser:     {Rate: perMin(1), Burst: 5},
					outbound.DimSession:  {Rate: perMin(1), Burst: 5},
					outbound.DimIPPrefix: {Rate: perMin(6), Burst: 30},
				},
			},
			outbound.PolicyAuthAccountOps: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimSession:  {Rate: perSec(2), Burst: 30},
					outbound.DimIPPrefix: {Rate: perSec(15), Burst: 150},
				},
			},

			// --- OAuth 2.0 / OIDC protocol endpoints ---
			outbound.PolicyOIDCAuthorize: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(15), Burst: 150},
					outbound.DimClient:   {Rate: perSec(30), Burst: 300},
				},
			},
			outbound.PolicyOIDCToken: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(50), Burst: 300},
					outbound.DimClient:   {Rate: perSec(20), Burst: 100},
				},
			},
			outbound.PolicyOIDCIntrospect: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(100), Burst: 600},
					outbound.DimClient:   {Rate: perSec(50), Burst: 250},
				},
			},
			outbound.PolicyOIDCRevoke: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(20), Burst: 120},
					outbound.DimClient:   {Rate: perSec(10), Burst: 60},
				},
			},
			outbound.PolicyOIDCUserInfo: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(40), Burst: 240},
					outbound.DimSub:      {Rate: perSec(5), Burst: 40},
				},
			},

			// --- Realm Management API (M2M service accounts) ---
			outbound.PolicyManagementRead: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(100), Burst: 600},
					outbound.DimClient:   {Rate: perSec(40), Burst: 200},
				},
			},
			outbound.PolicyManagementWrite: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(20), Burst: 120},
					outbound.DimClient:   {Rate: perSec(10), Burst: 60},
				},
			},

			// --- Administrator console & API ---
			outbound.PolicyAdminLoginVolume: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(1), Burst: 30},
				},
			},
			outbound.PolicyAdminLoginFail: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimIPID: {Rate: perMin(1), Burst: 5},
					outbound.DimID:   {Rate: perMin(1), Burst: 15},
				},
			},
			outbound.PolicyAdminMFAVerify: {
				Scope: ScopeGlobal,
				Rules: map[string]Rule{
					outbound.DimAdmin:    {Rate: perMin(1), Burst: 5}, // parity with user MFA
					outbound.DimIPPrefix: {Rate: perMin(6), Burst: 20},
				},
			},
			outbound.PolicyAdminAPIRead: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimAdmin: {Rate: perSec(20), Burst: 120},
				},
			},
			outbound.PolicyAdminAPIWrite: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimAdmin: {Rate: perSec(5), Burst: 30},
				},
			},
			outbound.PolicyAdminUnauth: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perMin(20), Burst: 20},
				},
			},

			// --- Public discovery, JWKS, static/SSR GET, docs ---
			outbound.PolicyPublicRead: {
				Scope: ScopeLocal,
				Rules: map[string]Rule{
					outbound.DimIPPrefix: {Rate: perSec(50), Burst: 300},
				},
			},
		},
	}
}

// Clone returns a deep copy of the catalog safe to mutate before constructing a limiter.
func (c Catalog) Clone() Catalog {
	out := Catalog{Policies: make(map[outbound.RateLimitPolicy]PolicySpec, len(c.Policies))}
	for p, spec := range c.Policies {
		rules := make(map[string]Rule, len(spec.Rules))
		for d, r := range spec.Rules {
			rules[d] = r
		}
		out.Policies[p] = PolicySpec{Scope: spec.Scope, Rules: rules}
	}
	return out
}

// Validate enforces fail-fast invariants on every policy and rule in the catalog.
func (c Catalog) Validate() error {
	if len(c.Policies) == 0 {
		return fmt.Errorf("rate limit catalog must define at least one policy")
	}
	for p, spec := range c.Policies {
		if p == "" {
			return fmt.Errorf("rate limit policy name must not be empty")
		}
		if spec.Scope != ScopeLocal && spec.Scope != ScopeGlobal {
			return fmt.Errorf("policy %q has invalid scope %q", p, spec.Scope)
		}
		if len(spec.Rules) == 0 {
			return fmt.Errorf("policy %q must define at least one dimension rule", p)
		}
		for dim, r := range spec.Rules {
			if dim == "" {
				return fmt.Errorf("policy %q has empty dimension name", p)
			}
			if r.Rate <= 0 || math.IsNaN(float64(r.Rate)) || math.IsInf(float64(r.Rate), 0) {
				return fmt.Errorf("policy %q dimension %q has invalid rate %v", p, dim, r.Rate)
			}
			if r.Burst <= 0 {
				return fmt.Errorf("policy %q dimension %q has invalid burst %d", p, dim, r.Burst)
			}
		}
	}
	return nil
}

// Lookup returns the PolicySpec and Rule for (policy, dimension).
func (c Catalog) Lookup(policy outbound.RateLimitPolicy, dimension string) (PolicySpec, Rule, bool) {
	spec, ok := c.Policies[policy]
	if !ok {
		return PolicySpec{}, Rule{}, false
	}
	r, ok := spec.Rules[dimension]
	if !ok {
		return spec, Rule{}, false
	}
	return spec, r, true
}
