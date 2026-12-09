package outbound

import "github.com/google/uuid"

// AuthRateLimiter enforces multi-dimensional rate limiting on authentication and recovery attempts.
type AuthRateLimiter interface {
	AllowAttempt(realmID uuid.UUID, clientIP, identifier string) bool
}
