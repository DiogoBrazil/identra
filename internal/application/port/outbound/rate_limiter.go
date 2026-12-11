package outbound

import "uuid"

// AuthRateLimiter enforces multi-dimensional rate limiting on authentication and recovery attempts.
type AuthRateLimiter interface {
	AllowAttempt(realmID uuid.UUID, clientIP, identifier string) bool
}
