package auth

import (
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/identity"
)

const (
	// UserSessionCookieName is the realm-isolated SSO cookie (Path=/realms/{slug}).
	UserSessionCookieName = "identra_sso_session"
	// AuthCSRFCookieName is the realm-isolated CSRF token cookie for SSR forms.
	AuthCSRFCookieName = "identra_auth_csrf"
	// MFAChallengeCookieName holds the signed short-lived state between password verification and MFA completion.
	MFAChallengeCookieName = "identra_mfa_challenge"
)

var (
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrRateLimited          = errors.New("too many authentication attempts")
	ErrRegistrationDisabled = errors.New("self-registration is disabled for this realm")
	ErrSessionInvalid       = errors.New("session is invalid or expired")
	ErrWeakPassword         = errors.New("password does not meet realm minimum length")
	ErrMFARequired          = errors.New("multi-factor authentication is required")
	ErrMFASetupRequired     = errors.New("multi-factor authentication setup is required")
)

// Session represents a realm-isolated user SSO session.
type Session struct {
	ID               uuid.UUID  `json:"id"`
	RealmID          uuid.UUID  `json:"realm_id"`
	UserID           uuid.UUID  `json:"user_id"`
	SessionTokenHash []byte     `json:"-"`
	CSRFTokenHash    []byte     `json:"-"`
	AuthTime         time.Time  `json:"auth_time"`
	AMR              []string   `json:"amr"`
	ACR              string     `json:"acr"`
	UserAgentHash    string     `json:"-"`
	ExpiresAt        time.Time  `json:"expires_at"`
	IdleExpiresAt    time.Time  `json:"idle_expires_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// AuthResult contains the newly minted session tokens (returned once) and principal.
type AuthResult struct {
	RawSessionToken string
	RawCSRFToken    string
	Session         Session
	User            identity.User
}
