// Package admin defines pure domain models, constants, and sentinel errors
// for instance and realm administrators.
package admin

import (
	"errors"
	"time"
	"uuid"
)

const (
	// MinPasswordLength follows NIST SP 800-63B Rev 4 baseline (15 chars).
	MinPasswordLength = 15
	// SessionTTL is the absolute admin session lifetime.
	SessionTTL = 8 * time.Hour
	// SessionIdleTTL is the admin session idle timeout.
	SessionIdleTTL = 1 * time.Hour
)

var (
	ErrAdminNotFound        = errors.New("administrator not found")
	ErrAdminAlreadyExists   = errors.New("administrator already exists")
	ErrBootstrapAlreadyDone = errors.New("global administrator already bootstrapped")
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrRateLimited          = errors.New("too many administrator sign-in attempts")
	ErrRateLimitUnavailable = errors.New("rate limiting service temporarily unavailable")
	ErrMFACodeReused        = errors.New("administrator TOTP code already used")
	ErrMFANotPending        = errors.New("no administrator TOTP enrollment is pending")
	ErrMFARequired          = errors.New("MFA code required")
	ErrInvalidMFACode       = errors.New("invalid MFA code")
	ErrLastGlobalAdmin      = errors.New("cannot disable or demote the last active global administrator")
	ErrForbidden            = errors.New("forbidden")
	ErrUnauthorized         = errors.New("unauthorized")
	ErrWeakPassword         = errors.New("administrator password must be at least 15 characters")
	ErrInvalidEmail         = errors.New("invalid administrator email")
	ErrSessionNotFound      = errors.New("admin session not found")
)

// RateLimitError wraps ErrRateLimited with the exact wait duration until the next token refills.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e RateLimitError) Error() string { return ErrRateLimited.Error() }
func (e RateLimitError) Unwrap() error { return ErrRateLimited }

// RetryAfterFrom extracts the Retry-After duration from err if it wraps RateLimitError.
func RetryAfterFrom(err error) time.Duration {
	var rl RateLimitError
	if errors.As(err, &rl) && rl.RetryAfter > 0 {
		return rl.RetryAfter
	}
	return 0
}

// Administrator represents an instance or realm administrator, completely separate from realm users.
type Administrator struct {
	ID            uuid.UUID `json:"id"`
	Email         string    `json:"email"`
	PasswordHash  string    `json:"-"`
	TOTPSecretEnc []byte    `json:"-"`
	// TOTPPendingEnc is a candidate secret awaiting confirmation; TOTPSecretEnc stays active meanwhile.
	TOTPPendingEnc []byte `json:"-"`
	// TOTPLastTimestep is the last accepted TOTP time step, so a code cannot be replayed.
	TOTPLastTimestep int64     `json:"-"`
	MFAEnabled       bool      `json:"mfa_enabled"`
	IsGlobalAdmin    bool      `json:"is_global_admin"`
	Enabled          bool      `json:"enabled"`
	Version          int       `json:"version"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Membership links a realm administrator to a specific realm.
type Membership struct {
	AdministratorID uuid.UUID `json:"administrator_id"`
	RealmID         uuid.UUID `json:"realm_id"`
	Role            string    `json:"role"`
	CreatedAt       time.Time `json:"created_at"`
}

// Session represents an authenticated same-origin administrative session.
type Session struct {
	ID              uuid.UUID
	AdministratorID uuid.UUID
	TokenHash       []byte
	CSRFTokenHash   []byte
	MFAVerifiedAt   *time.Time
	ExpiresAt       time.Time
	IdleExpiresAt   time.Time
	RevokedAt       *time.Time
	CreatedAt       time.Time
}

// SessionActor is the authenticated administrative principal attached to requests.
type SessionActor struct {
	SessionID     uuid.UUID   `json:"session_id"`
	AdminID       uuid.UUID   `json:"admin_id"`
	Email         string      `json:"email"`
	IsGlobalAdmin bool        `json:"is_global_admin"`
	RealmIDs      []uuid.UUID `json:"realm_ids"`
	MFAVerified   bool        `json:"mfa_verified"`
	CSRFTokenHash []byte      `json:"-"`
}
