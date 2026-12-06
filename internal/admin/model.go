package admin

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

const (
	// AdminSessionCookieName is the isolated cookie name for the admin API.
	AdminSessionCookieName = "identra_admin_session"
	// AdminMinPasswordLength follows NIST SP 800-63B Rev 4 baseline (15 chars).
	AdminMinPasswordLength = 15
	// AdminSessionTTL is the absolute admin session lifetime.
	AdminSessionTTL = 8 * time.Hour
	// AdminSessionIdleTTL is the admin session idle timeout.
	AdminSessionIdleTTL = 1 * time.Hour
)

var (
	ErrAdminNotFound        = errors.New("administrator not found")
	ErrAdminAlreadyExists   = errors.New("administrator already exists")
	ErrBootstrapAlreadyDone = errors.New("global administrator already bootstrapped")
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrMFARequired          = errors.New("MFA code required")
	ErrInvalidMFACode       = errors.New("invalid MFA code")
	ErrLastGlobalAdmin      = errors.New("cannot disable or demote the last active global administrator")
	ErrForbidden            = errors.New("forbidden")
	ErrUnauthorized         = errors.New("unauthorized")
	ErrWeakPassword         = errors.New("administrator password must be at least 15 characters")
	ErrInvalidEmail         = errors.New("invalid administrator email")
	ErrSessionNotFound      = errors.New("admin session not found")
)

// Administrator represents an instance or realm administrator, completely separate from realm users.
type Administrator struct {
	ID            uuid.UUID `json:"id"`
	Email         string    `json:"email"`
	PasswordHash  string    `json:"-"`
	TOTPSecretEnc []byte    `json:"-"`
	MFAEnabled    bool      `json:"mfa_enabled"`
	IsGlobalAdmin bool      `json:"is_global_admin"`
	Enabled       bool      `json:"enabled"`
	Version       int       `json:"version"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Membership links a realm administrator to a specific realm.
type Membership struct {
	AdministratorID uuid.UUID `json:"administrator_id"`
	RealmID         uuid.UUID `json:"realm_id"`
	Role            string    `json:"role"`
	CreatedAt       time.Time `json:"created_at"`
}

// AdminSession represents an authenticated same-origin administrative session.
type AdminSession struct {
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

// SessionActor is the authenticated administrative principal attached to HTTP requests.
type SessionActor struct {
	SessionID     uuid.UUID   `json:"session_id"`
	AdminID       uuid.UUID   `json:"admin_id"`
	Email         string      `json:"email"`
	IsGlobalAdmin bool        `json:"is_global_admin"`
	RealmIDs      []uuid.UUID `json:"realm_ids"`
	MFAVerified   bool        `json:"mfa_verified"`
	CSRFTokenHash []byte      `json:"-"`
}
