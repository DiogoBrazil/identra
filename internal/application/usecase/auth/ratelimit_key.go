package auth

import (
	"context"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/shared/ipkey"
)

// rateLimitKey folds a login identifier the way the identity lookup does (Unicode NFKC, case and
// surrounding space), so spelling variants of one account share a single attempt budget. A numeric
// identifier (CPF or E.164 phone) also loses the separators their normalizers ignore ('.', '-',
// '(', ')' and spaces): "123.456.789-09" and "12345678909" are the same account and the same budget.
func rateLimitKey(raw string) string {
	key := strings.ToLower(identityentity.CleanUnicode(strings.TrimSpace(raw)))
	if digits, ok := numericIdentifier(key); ok {
		return digits
	}
	return key
}

// ipIdentifierKey binds a normalized IP prefix (IPv4 /32, IPv6 /64) to a folded identifier.
func ipIdentifierKey(clientIP, normalizedID string) string {
	p := ipkey.Prefix(clientIP)
	if p == "" || normalizedID == "" {
		return ""
	}
	return p + "|" + normalizedID
}

// allowRateLimit checks limiter and maps store unavailability to ErrRateLimitUnavailable (HTTP 503)
// and budget exhaustion to RateLimitError wrapping ErrRateLimited (HTTP 429 + dynamic Retry-After).
func allowRateLimit(ctx context.Context, limiter outbound.RateLimiter, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) error {
	if limiter == nil {
		return nil
	}
	dec, err := limiter.Allow(ctx, policy, realmID, subjects...)
	if err != nil {
		return authentity.ErrRateLimitUnavailable
	}
	if !dec.Allowed {
		return authentity.RateLimitError{RetryAfter: dec.RetryAfter}
	}
	return nil
}

// acquireRateLimit consumes one reservation and returns a single-use RateLimitLease (nil on denial/error).
func acquireRateLimit(ctx context.Context, limiter outbound.RateLimiter, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) (*outbound.RateLimitLease, error) {
	dec, lease, err := outbound.AcquireRateLimit(ctx, limiter, policy, realmID, subjects...)
	if err != nil {
		return nil, authentity.ErrRateLimitUnavailable
	}
	if !dec.Allowed {
		return nil, authentity.RateLimitError{RetryAfter: dec.RetryAfter}
	}
	return lease, nil
}

// numericIdentifier drops identifier separators and reports whether what is left is an optional
// leading '+' followed by digits only.
func numericIdentifier(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	digits := 0
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
			digits++
		case r == '+' && i == 0:
			b.WriteRune(r)
		case r == '.' || r == '-' || r == '(' || r == ')' || r == ' ':
		default:
			return "", false
		}
	}
	return b.String(), digits > 0
}
