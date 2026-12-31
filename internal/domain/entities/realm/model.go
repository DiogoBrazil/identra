package realm

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"
)

// Status represents whether a realm is active or disabled.
type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// MFA policies for Settings.MFAPolicy.
const (
	MFAPolicyOptional = "optional"
	MFAPolicyRequired = "required"
)

// Values for Settings.EmailChangeCurrentConfirmation. An empty value means
// EmailChangeConfirmationWithoutMFA.
const (
	EmailChangeConfirmationWithoutMFA = "without_mfa"
	EmailChangeConfirmationNever      = "never"
)

var (
	slugRegexp     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	hexColorRegexp = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	reservedSlugs  = []string{"admin", "api", "healthz", "readyz", ".well-known", "static", "assets"}

	ErrInvalidSlug          = errors.New("invalid realm slug")
	ErrSlugReserved         = errors.New("realm slug is reserved")
	ErrInvalidTheme         = errors.New("invalid realm theme")
	ErrInvalidSettings      = errors.New("invalid realm settings")
	ErrRealmNotFound        = errors.New("realm not found")
	ErrRealmConflict        = errors.New("realm version conflict or duplicate slug")
	ErrRealmMustBeDisabled  = errors.New("realm must be disabled before deletion")
	ErrRealmHasDependencies = errors.New("realm has linked users or clients")
)

// DependencyError reports active links (users or OIDC clients) that block realm deletion.
type DependencyError struct {
	UsersCount   int
	ClientsCount int
}

// Error returns a human-readable summary of blocking dependencies.
func (e *DependencyError) Error() string {
	return fmt.Sprintf("realm has %d linked user(s) and %d linked client(s)", e.UsersCount, e.ClientsCount)
}

// Unwrap allows errors.Is(err, ErrRealmHasDependencies) matching.
func (e *DependencyError) Unwrap() error {
	return ErrRealmHasDependencies
}

// Settings holds validated per-realm authentication and security defaults.
type Settings struct {
	SelfRegistrationEnabled bool   `json:"self_registration_enabled"`
	SelfDeletionEnabled     bool   `json:"self_deletion_enabled"`
	MFAPolicy               string `json:"mfa_policy"` // "optional" | "required"
	PasswordMinLength       int    `json:"password_min_length"`
	SessionTTLSeconds       int    `json:"session_ttl_seconds"`
	SessionIdleSeconds      int    `json:"session_idle_seconds"`
	// StandardClaims maps OIDC standard claims (name, email, ...) to realm attribute names.
	// nil keeps the legacy same-name mapping; an empty object disables standard claims.
	StandardClaims map[string]string `json:"standard_claims"`
	// PasswordResetEnabled exposes self-service password reset by e-mail (requires SMTP).
	PasswordResetEnabled bool `json:"password_reset_enabled"`
	// RecoveryEmailAttribute names the realm e-mail attribute: it receives password reset and
	// verification links, and users must verify it before signing in.
	RecoveryEmailAttribute string `json:"recovery_email_attribute,omitempty"`
	// EmailChangeCurrentConfirmation decides when a self-service e-mail change must also be confirmed
	// by the current address: "without_mfa" (default) or "never".
	EmailChangeCurrentConfirmation string `json:"email_change_current_confirmation,omitempty"`
}

// DefaultSettings returns Secure-by-Default settings aligned with NIST SP 800-63B Rev 4.
func DefaultSettings() Settings {
	return Settings{
		SelfRegistrationEnabled: false,
		SelfDeletionEnabled:     false,
		MFAPolicy:               MFAPolicyOptional,
		PasswordMinLength:       15,
		SessionTTLSeconds:       86400, // 24h
		SessionIdleSeconds:      7200,  // 2h

		EmailChangeCurrentConfirmation: EmailChangeConfirmationWithoutMFA,
	}
}

// MFARequired reports whether every user of the realm must sign in with a second factor.
func (s Settings) MFARequired() bool { return s.MFAPolicy == MFAPolicyRequired }

// EffectivePasswordMinLength returns the configured minimum password length or the default.
func (s Settings) EffectivePasswordMinLength() int {
	return orDefault(s.PasswordMinLength, DefaultSettings().PasswordMinLength)
}

// EffectiveSessionTTL returns the absolute session lifetime or the default.
func (s Settings) EffectiveSessionTTL() time.Duration {
	return time.Duration(orDefault(s.SessionTTLSeconds, DefaultSettings().SessionTTLSeconds)) * time.Second
}

// EffectiveSessionIdle returns the session idle timeout or the default.
func (s Settings) EffectiveSessionIdle() time.Duration {
	return time.Duration(orDefault(s.SessionIdleSeconds, DefaultSettings().SessionIdleSeconds)) * time.Second
}

func orDefault(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// Validate checks bounds on realm security settings.
func (s Settings) Validate() error {
	switch s.MFAPolicy {
	case "", MFAPolicyOptional, MFAPolicyRequired:
	default:
		return fmtError(ErrInvalidSettings, "mfa_policy must be optional or required")
	}
	switch s.EmailChangeCurrentConfirmation {
	case "", EmailChangeConfirmationWithoutMFA, EmailChangeConfirmationNever:
	default:
		return fmtError(ErrInvalidSettings, "email_change_current_confirmation must be without_mfa or never")
	}
	if s.PasswordMinLength != 0 {
		minAllowed := 8
		if !s.MFARequired() {
			minAllowed = 15
		}
		if s.PasswordMinLength < minAllowed || s.PasswordMinLength > 128 {
			return fmtError(ErrInvalidSettings, "password_min_length violates NIST SP 800-63B Rev 4 minimum")
		}
	}
	if s.SessionTTLSeconds != 0 && (s.SessionTTLSeconds < 300 || s.SessionTTLSeconds > 30*86400) {
		return fmtError(ErrInvalidSettings, "session_ttl_seconds must be between 300 and 2592000")
	}
	if s.SessionIdleSeconds != 0 && (s.SessionIdleSeconds < 60 || s.SessionIdleSeconds > 7*86400) {
		return fmtError(ErrInvalidSettings, "session_idle_seconds must be between 60 and 604800")
	}
	if err := validateStandardClaims(s.StandardClaims); err != nil {
		return err
	}
	if s.RecoveryEmailAttribute != "" && !attributeNameRegexp.MatchString(s.RecoveryEmailAttribute) {
		return fmtError(ErrInvalidSettings, "recovery_email_attribute must be a valid attribute name")
	}
	if s.PasswordResetEnabled && s.RecoveryEmailAttribute == "" {
		return fmtError(ErrInvalidSettings, "password_reset_enabled requires recovery_email_attribute")
	}
	// Self-registered users choose their password through the e-mail verification link.
	if s.SelfRegistrationEnabled && s.RecoveryEmailAttribute == "" {
		return fmtError(ErrInvalidSettings, "self_registration_enabled requires recovery_email_attribute")
	}
	return nil
}

// Theme holds declarative, XSS-safe UI customization options for a realm. The logo is not part of
// the theme: it is stored apart (see Logo) and changed only through its own endpoints.
type Theme struct {
	PrimaryColor    string `json:"primary_color,omitempty"`
	BackgroundColor string `json:"background_color,omitempty"`
	DefaultLocale   string `json:"default_locale,omitempty"` // "pt-BR" | "en"
}

// Validate ensures theme colors and locale are safe.
func (t Theme) Validate() error {
	if t.PrimaryColor != "" && !hexColorRegexp.MatchString(t.PrimaryColor) {
		return fmtError(ErrInvalidTheme, "primary_color must be a 6-digit hex color")
	}
	if t.BackgroundColor != "" && !hexColorRegexp.MatchString(t.BackgroundColor) {
		return fmtError(ErrInvalidTheme, "background_color must be a 6-digit hex color")
	}
	switch t.DefaultLocale {
	case "", "pt-BR", "en":
	default:
		return fmtError(ErrInvalidTheme, "default_locale must be pt-BR or en")
	}
	return nil
}

func fmtError(sentinel error, msg string) error {
	return errors.Join(sentinel, errors.New(msg))
}

// ValidateSlug checks that slug conforms to the immutable OIDC issuer path rules.
func ValidateSlug(slug string) error {
	if !slugRegexp.MatchString(slug) || strings.Contains(slug, "--") {
		return ErrInvalidSlug
	}
	if slices.Contains(reservedSlugs, slug) {
		return ErrSlugReserved
	}
	return nil
}

// Realm represents an isolated identity tenant.
type Realm struct {
	ID          uuid.UUID `json:"id"`
	Slug        string    `json:"slug"`
	DisplayName string    `json:"display_name"`
	// Subtitle is optional plain text shown under the name on the sign-in pages; "" shows nothing.
	Subtitle string   `json:"subtitle"`
	Status   Status   `json:"status"`
	Settings Settings `json:"settings"`
	Theme    Theme    `json:"theme"`
	// Logo identifies the realm's custom logo; nil means the default Identra mark.
	Logo *LogoRef `json:"logo"`
	// LoginWithoutEmail is derived from the published schema: the realm signs users in with another
	// attribute, so an unverified e-mail does not block access. False is the stricter rule.
	LoginWithoutEmail bool      `json:"login_without_email"`
	Version           int       `json:"version"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}
