package outbound

import (
	"context"
	"time"
	"uuid"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

// AuthRepository defines realm-isolated persistence for user credentials and SSO sessions.
type AuthRepository interface {
	GetPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (string, error)
	UpdatePasswordCredential(ctx context.Context, realmID, userID uuid.UUID, verifiedHash, newHash string) error
	CreateSession(ctx context.Context, realmID uuid.UUID, session authentity.Session, verifiedHash, rehash string) error
	GetSessionByTokenHash(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (authentity.Session, identityentity.User, error)
	TouchSession(ctx context.Context, realmID, sessionID uuid.UUID, newIdleExpiry time.Time) error
	ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]authentity.Session, error)
	RevokeSession(ctx context.Context, realmID, sessionID, userID uuid.UUID) ([]authentity.LogoutTarget, error)
	ChangePassword(ctx context.Context, realmID, userID, keepSessionID uuid.UUID, verifiedHash, newHash string) ([]authentity.LogoutTarget, error)
	RevokeAllUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]authentity.LogoutTarget, error)
	DeleteUserAccount(ctx context.Context, realmID, userID, sessionID uuid.UUID, verifiedHash string) ([]authentity.LogoutTarget, error)
}

// MFARepository defines realm-isolated persistence for TOTP credentials and recovery codes.
type MFARepository interface {
	// SavePendingTOTP stores a candidate secret. An already active factor is left untouched and keeps
	// authenticating until the candidate is confirmed.
	SavePendingTOTP(ctx context.Context, realmID, userID uuid.UUID, secretEncB64 string) error
	// GetTOTPForUpdate locks the active factor and passes its secret to fn.
	GetTOTPForUpdate(ctx context.Context, realmID, userID uuid.UUID, fn func(secretEncB64 string, meta authentity.TOTPMetadata) (newMeta *authentity.TOTPMetadata, err error)) error
	// GetPendingTOTPForUpdate locks the credential and passes the candidate secret awaiting confirmation
	// to fn, or returns ErrMFANotConfigured when there is none.
	GetPendingTOTPForUpdate(ctx context.Context, realmID, userID uuid.UUID, fn func(secretEncB64 string) error) error
	// ActivateTOTPAndSaveRecoveryCodes promotes confirmedSecretEncB64 to the active factor, provided it is
	// still the pending candidate, and replaces the recovery codes. Every session of the user except
	// keepSessionID (all of them when nil) is revoked with its grants; the logout targets are returned.
	ActivateTOTPAndSaveRecoveryCodes(ctx context.Context, realmID, userID uuid.UUID, confirmedSecretEncB64 string, meta authentity.TOTPMetadata, codeHashes []string, keepSessionID *uuid.UUID) ([]authentity.LogoutTarget, error)
	ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, codeHash string) error
	GetTOTPStatus(ctx context.Context, realmID, userID uuid.UUID) (authentity.TOTPStatus, error)
	GetPendingTOTPSecret(ctx context.Context, realmID, userID uuid.UUID) (string, error)
	DisableTOTP(ctx context.Context, realmID, userID uuid.UUID) error
}

// ActionTokenRepository persists single-use action tokens for password resets.
type ActionTokenRepository interface {
	CreateActionToken(ctx context.Context, realmID, userID uuid.UUID, purpose string, targetAttrID *uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time) error
	ConsumeActionToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (uuid.UUID, *uuid.UUID, string, error)
	ActionTokenValid(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (bool, error)
	ResetPassword(ctx context.Context, realmID uuid.UUID, tokenHash []byte, newHash, emailAttr string) (uuid.UUID, []authentity.LogoutTarget, error)
}

// VerificationTokenRepository persists e-mail verification links in action_tokens.
type VerificationTokenRepository interface {
	IssueVerificationToken(ctx context.Context, realmID, userID uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time) error
	PeekVerificationToken(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (authentity.VerificationToken, error)
	CompleteVerification(ctx context.Context, realmID uuid.UUID, tokenHash []byte, emailAttr, newHash string) (uuid.UUID, error)
	HasPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (bool, error)
}

// EmailChangeCreateParams carries the validated state for persisting a new pending e-mail change.
type EmailChangeCreateParams struct {
	RealmID            uuid.UUID
	UserID             uuid.UUID
	AttributeID        uuid.UUID
	AttributeName      string
	OldEmail           string
	NewEmail           string
	NewEmailNormalized string
	// RequestedSessionID must still be active when the request is stored.
	RequestedSessionID uuid.UUID
	// VerifiedPasswordHash is the hash the step-up checked; a password changed since then is refused.
	VerifiedPasswordHash        string
	RequiresCurrentConfirmation bool
	ConfirmTokenHash            []byte
	// ApproveTokenHash is stored only when RequiresCurrentConfirmation is set.
	ApproveTokenHash []byte
	CancelTokenHash  []byte
	ExpiresAt        time.Time
}

// EmailChangeRotateParams carries fresh tokens for the sides of a pending change that have not
// confirmed yet. Earlier cancel links stay valid.
type EmailChangeRotateParams struct {
	RealmID uuid.UUID
	UserID  uuid.UUID
	// AttributeID and AttributeName identify the realm's current e-mail attribute; a request made for
	// another one is refused.
	AttributeID      uuid.UUID
	AttributeName    string
	ConfirmTokenHash []byte
	ApproveTokenHash []byte
	CancelTokenHash  []byte
	ExpiresAt        time.Time
	Cooldown         time.Duration
}

// EmailChangeConfirmParams carries one confirmation (PurposeEmailChange for the new address,
// PurposeEmailChangeApprove for the current one).
type EmailChangeConfirmParams struct {
	RealmID               uuid.UUID
	Purpose               string
	TokenHash             []byte
	ExpectedSchemaVersion int
	AttributeID           uuid.UUID
	AttributeName         string
	CallerSessionID       *uuid.UUID
	// BuildUpdated merges and validates the profile; it runs only for the last required confirmation.
	BuildUpdated func(currentAttrs map[string]any, attrName, newEmail string) (map[string]any, []identityentity.UniqueAttributeEntry, error)
}

// EmailChangeRepository manages realm-isolated pending e-mail changes and atomic completion.
type EmailChangeRepository interface {
	GetPendingEmailChange(ctx context.Context, realmID, userID uuid.UUID) (*authentity.EmailChangeRequest, error)
	IsUniqueAttributeAvailable(ctx context.Context, realmID, attributeID uuid.UUID, normalizedValue string, excludeUserID uuid.UUID) (bool, error)
	CreateEmailChangeRequest(ctx context.Context, p EmailChangeCreateParams) (authentity.EmailChangeRequest, error)
	RotateEmailChangeTokens(ctx context.Context, p EmailChangeRotateParams) (authentity.EmailChangeRequest, error)
	CancelPendingEmailChange(ctx context.Context, realmID, userID uuid.UUID) (bool, error)
	PeekEmailChangeToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (authentity.EmailChangePreview, error)
	CancelEmailChangeByToken(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (uuid.UUID, error)
	// ConfirmEmailChange records one confirmation and, when it is the last one required, applies the change.
	ConfirmEmailChange(ctx context.Context, p EmailChangeConfirmParams) (authentity.EmailChangeResult, error)
}
