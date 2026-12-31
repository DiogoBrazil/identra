package identity

import (
	"errors"
	"fmt"
	"maps"
	"time"
	"uuid"
)

var (
	ErrUserNotFound                    = errors.New("user not found")
	ErrDuplicateAttribute              = errors.New("unique attribute value already exists in realm")
	ErrUserConflict                    = errors.New("user version conflict")
	ErrAttributeNotEditable            = errors.New("attribute is not editable by user")
	ErrEmailChangeRequiresVerification = errors.New("e-mail change requires verification flow")
	ErrSchemaNotPublished              = errors.New("realm does not have a published user schema")
	ErrSchemaNotFound                  = errors.New("user schema version not found")
	ErrSchemaVersionConflict           = errors.New("schema draft state conflict")
)

// User represents a realm-isolated digital identity with dynamic JSONB attributes.
type User struct {
	ID            uuid.UUID      `json:"id"`
	RealmID       uuid.UUID      `json:"realm_id"`
	Enabled       bool           `json:"enabled"`
	LockedUntil   *time.Time     `json:"locked_until,omitempty"`
	Attributes    map[string]any `json:"attributes"`
	SchemaVersion int            `json:"schema_version"`
	Version       int            `json:"version"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	// EmailVerifiedAt is set once the user proved access to the realm e-mail attribute
	// (verification link, password reset) or an administrator marked it verified.
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	// Avatar identifies the user's custom profile photo; nil means initials fallback.
	Avatar *AvatarRef `json:"avatar"`
}

// EmailVerified reports whether the user's e-mail has been verified.
func (u User) EmailVerified() bool { return u.EmailVerifiedAt != nil }

// CanSignInAt reports whether the user is enabled and not locked at now.
func (u User) CanSignInAt(now time.Time) bool {
	return u.Enabled && (u.LockedUntil == nil || !now.Before(*u.LockedUntil))
}

// DuplicateAttributeError wraps ErrDuplicateAttribute with metadata about the colliding unique attribute.
type DuplicateAttributeError struct {
	AttributeID    uuid.UUID
	AttributeName  string
	AttributeLabel string
}

func (e *DuplicateAttributeError) Error() string {
	if e.AttributeName != "" {
		return fmt.Sprintf("unique attribute %q value already exists in realm", e.AttributeName)
	}
	return ErrDuplicateAttribute.Error()
}

func (e *DuplicateAttributeError) Unwrap() error { return ErrDuplicateAttribute }

// UniqueAttributeEntry represents an atomic uniqueness & login lookup index row.
type UniqueAttributeEntry struct {
	AttributeID       uuid.UUID
	AttributeName     string
	AttributeLabel    string
	NormalizedValue   string
	IsLoginIdentifier bool
}

// CredentialType enumerates credential mechanisms stored separately from profile JSONB.
type CredentialType string

const (
	CredentialPassword CredentialType = "password"
	CredentialTOTP     CredentialType = "totp"
)

// Credential represents an authentication credential record for a user.
type Credential struct {
	ID         uuid.UUID
	RealmID    uuid.UUID
	UserID     uuid.UUID
	Type       CredentialType
	SecretData string
	Metadata   map[string]any
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Masked returns a copy suitable for responses that must hide sensitive attributes.
func (u User) Masked(def SchemaDefinition) User {
	u.Attributes = maps.Clone(u.Attributes)
	for _, a := range def.Attributes {
		if _, ok := u.Attributes[a.Name]; ok && a.Sensitive {
			u.Attributes[a.Name] = "[SENSITIVE]"
		}
	}
	return u
}
