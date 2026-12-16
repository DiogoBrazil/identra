// Package auth defines pure domain models, constants, sentinel errors, and rules
// for user authentication, SSO sessions, MFA, password recovery, and e-mail verification.
package auth

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
	"uuid"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

const (
	PurposePasswordReset          = "password_reset"
	PurposeIdentifierVerification = "identifier_verification"
	PurposeEmailChange            = "email_change"
	PurposeEmailChangeCancel      = "email_change_cancel"
	UserTOTPPurpose               = "user_totp_secret"
	RecoveryCodeCount             = 10
	PasswordResetTTL              = 15 * time.Minute
	EmailVerificationTTL          = 24 * time.Hour
	EmailChangeTTL                = 24 * time.Hour
	EmailChangeResendCooldown     = 60 * time.Second
)

var (
	ErrInvalidCredentials      = errors.New("invalid credentials")
	ErrRateLimited             = errors.New("too many authentication attempts")
	ErrRateLimitUnavailable    = errors.New("rate limiting service temporarily unavailable")
	ErrRegistrationDisabled    = errors.New("self-registration is disabled for this realm")
	ErrSelfDeletionDisabled    = errors.New("self-service account deletion is disabled for this realm")
	ErrSessionInvalid          = errors.New("session is invalid or expired")
	ErrWeakPassword            = errors.New("password does not meet realm minimum length")
	ErrMFARequired             = errors.New("multi-factor authentication is required")
	ErrMFASetupRequired        = errors.New("multi-factor authentication setup is required")
	ErrMFANotConfigured        = errors.New("TOTP MFA is not configured")
	ErrInvalidMFACode          = errors.New("invalid MFA verification code")
	ErrMFACodeReused           = errors.New("TOTP code already used in this time window")
	ErrInvalidRecovery         = errors.New("invalid or already used recovery code")
	ErrMFAPolicyRequired       = errors.New("the realm requires multi-factor authentication")
	ErrActionTokenInvalid      = errors.New("action token is invalid, expired, or already consumed")
	ErrRecoveryUnavailable     = errors.New("password recovery is not available for this realm")
	ErrEmailNotVerified        = errors.New("e-mail address not verified")
	ErrVerificationUnavailable = errors.New("e-mail verification is not available for this realm")
	ErrNoEmailAddress          = errors.New("user has no e-mail address")
	ErrPasswordRequired        = errors.New("a password must be chosen to complete verification")
	ErrEmailChangeUnavailable  = errors.New("e-mail change is not available for this realm")
	ErrEmailChangeNotEditable  = errors.New("e-mail address is managed by the organization")
	ErrEmailChangeSameAddress  = errors.New("new e-mail address matches the current address")
	ErrEmailChangeNoPending    = errors.New("no pending e-mail change request")
	ErrEmailChangeCooldown     = errors.New("please wait before requesting another confirmation e-mail")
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
	User            identityentity.User
}

// LogoutTarget is a client that took part in a terminated SSO session and registered an
// OpenID Connect Back-Channel Logout endpoint.
type LogoutTarget struct {
	ClientID  string
	URI       string
	SessionID uuid.UUID
	UserID    uuid.UUID
}

// SessionScope selects the SSO sessions of one user to terminate.
type SessionScope struct {
	UserID uuid.UUID
	// SessionIDs limits termination to these sessions. Empty means every session of the user.
	SessionIDs []uuid.UUID
	// ExceptID keeps one session alive (the caller's own, after a password change).
	ExceptID *uuid.UUID
}

// TOTPMetadata tracks TOTP activation and anti-replay timestep state.
type TOTPMetadata struct {
	Enabled      bool  `json:"enabled"`
	LastTimestep int64 `json:"last_timestep"`
}

// TOTPEnrollment contains the newly generated TOTP secret and otpauth:// URI for activation.
type TOTPEnrollment struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioning_uri"`
}

// TOTPStatus summarizes a user's TOTP configuration and recovery code reserve.
type TOTPStatus struct {
	Enabled                bool
	Pending                bool
	RemainingRecoveryCodes int
}

// VerificationToken describes a pending, unexpired verification link.
type VerificationToken struct {
	UserID      uuid.UUID
	TargetValue string
	HasPassword bool
}

// EmailChangeRequest represents an active or historical self-service e-mail change request.
type EmailChangeRequest struct {
	ID                 uuid.UUID
	RealmID            uuid.UUID
	UserID             uuid.UUID
	AttributeID        uuid.UUID
	AttributeName      string
	OldEmail           string
	NewEmail           string
	NewEmailNormalized string
	RequestedSessionID *uuid.UUID
	Status             string
	ExpiresAt          time.Time
	LastSentAt         time.Time
	CreatedAt          time.Time
}

// EmailChangePreview holds read-only information shown on GET confirmation or veto pages.
type EmailChangePreview struct {
	RequestID uuid.UUID
	UserID    uuid.UUID
	OldEmail  string
	NewEmail  string
	ExpiresAt time.Time
}

// EmailChangeResult summarizes the outcome of confirming an e-mail change.
type EmailChangeResult struct {
	UserID              uuid.UUID
	NewEmail            string
	PreservedSession    bool
	RevokedSessionCount int
	LogoutTargets       []LogoutTarget
}

// EmailVerificationRequired reports whether users of rl must verify their e-mail before signing in.
// It applies to every realm with an e-mail attribute; without one there is nothing to verify.
// WeakPasswordError reports a password shorter than the realm minimum; it matches ErrWeakPassword.
type WeakPasswordError struct {
	MinLength int
}

func (e *WeakPasswordError) Error() string {
	return fmt.Sprintf("%v: minimum length is %d", ErrWeakPassword, e.MinLength)
}

func (e *WeakPasswordError) Unwrap() error { return ErrWeakPassword }

// CheckPasswordLength enforces the realm minimum password length, counted in characters.
func CheckPasswordLength(s realmentity.Settings, password string) error {
	if minLen := s.EffectivePasswordMinLength(); utf8.RuneCountInString(password) < minLen {
		return &WeakPasswordError{MinLength: minLen}
	}
	return nil
}

func EmailVerificationRequired(rl realmentity.Realm) bool {
	return rl.Settings.RecoveryEmailAttribute != ""
}

// HashSessionToken returns the lookup SHA-256 hash stored for a raw SSO session cookie value.
func HashSessionToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
