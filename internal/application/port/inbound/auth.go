package inbound

import (
	"context"
	"uuid"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// AuthUseCase defines end-user password authentication, self-registration, and SSO session lifecycle.
type AuthUseCase interface {
	AuthenticatePassword(ctx context.Context, rl realmentity.Realm, identifier, password, clientIP, userAgent string) (authentity.AuthResult, error)
	RegisterSelf(ctx context.Context, rl realmentity.Realm, attrs map[string]any, clientIP, authRequestID string) (identityentity.User, error)
	CompleteMFALogin(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, userAgent string) (authentity.AuthResult, error)
	VerifyCurrentPassword(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword string) error
	// ReauthenticateForSensitiveChange proves the account password (plus a current TOTP code when a
	// second factor is active) before a self-service change to a login identifier or recovery e-mail.
	ReauthenticateForSensitiveChange(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) (authentity.ReauthProof, error)
	// ChallengeBinding digests the user's password credential; it changes whenever the password does.
	ChallengeBinding(ctx context.Context, realmID, userID uuid.UUID) (string, error)
	ValidateSession(ctx context.Context, rl realmentity.Realm, rawSessionToken string) (authentity.Session, identityentity.User, error)
	ChangePassword(ctx context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, newPassword string) error
	ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]authentity.Session, error)
	RevokeUserSession(ctx context.Context, rl realmentity.Realm, userID, sessionID uuid.UUID) error
	LogoutSession(ctx context.Context, rl realmentity.Realm, sess authentity.Session) error
	RevokeAllSessions(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, actorType string, actorID *uuid.UUID) error
	// EnrollAccountTOTP starts a TOTP enrollment; replacing an active factor requires the current
	// password and a code of that factor.
	EnrollAccountTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName, currentPassword, code string) error
	// DisableAccountTOTP removes the factor after proving the current password and a code of it.
	DisableAccountTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, currentPassword, code string) error
	// DeleteOwnAccount permanently deletes the authenticated user's account after proving current
	// password (and active second factor when enabled), revoking all sessions/grants atomically and
	// dispatching OIDC Back-Channel Logout notifications.
	DeleteOwnAccount(ctx context.Context, rl realmentity.Realm, sess authentity.Session, currentPassword, mfaCode string) error
}

// SelfRegistrationWithAvatar is optionally implemented by AuthUseCase providers that support
// uploading an optional profile photo atomically during self-registration.
type SelfRegistrationWithAvatar interface {
	RegisterSelfWithAvatar(ctx context.Context, rl realmentity.Realm, attrs map[string]any, rawAvatar []byte, clientIP, authRequestID string) (identityentity.User, error)
}

// MFAUseCase manages TOTP enrollment, confirmation, verification, recovery codes, and disabling.
type MFAUseCase interface {
	EnrollTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName string) (authentity.TOTPEnrollment, error)
	// ConfirmTOTP activates the pending factor and ends every other session of the user, keeping only
	// keepSessionID when it is not nil.
	ConfirmTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, code string, keepSessionID *uuid.UUID) ([]string, error)
	VerifyTOTP(ctx context.Context, realmID, userID uuid.UUID, code string) error
	ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, rawCode string) error
	// VerifySecondFactor accepts a current TOTP code (its timestep is consumed) or a recovery code (spent).
	VerifySecondFactor(ctx context.Context, realmID, userID uuid.UUID, code string) error
	Status(ctx context.Context, realmID, userID uuid.UUID) (authentity.TOTPStatus, error)
	PendingEnrollment(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, accountName string) (authentity.TOTPEnrollment, error)
	DisableTOTP(ctx context.Context, rl realmentity.Realm, userID uuid.UUID) error
	RenderQRPNG(provisioningURI string, size int) ([]byte, error)
}

// RecoveryUseCase manages self-service password reset requests and completion.
type RecoveryUseCase interface {
	Available(rl realmentity.Realm) bool
	RequestPasswordReset(ctx context.Context, rl realmentity.Realm, identifier, clientIP, authRequestID string) error
	ResetTokenValid(ctx context.Context, rl realmentity.Realm, rawToken string) bool
	CompletePasswordReset(ctx context.Context, rl realmentity.Realm, rawToken, newPassword string) error
}

// PasswordResetIssuer sends a password reset link on behalf of a caller that already knows the
// account, such as a service account of the realm.
type PasswordResetIssuer interface {
	SendPasswordReset(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID) error
}

// VerificationUseCase manages e-mail verification link issuance, inspection, and completion.
type VerificationUseCase interface {
	CanSend(rl realmentity.Realm) bool
	SendVerification(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID, authRequestID string) error
	// SendIfDeliverable sends a link when the realm and instance can deliver one to the user's
	// address, and reports whether it did.
	SendIfDeliverable(ctx context.Context, rl realmentity.Realm, user identityentity.User, actorType string, actorID *uuid.UUID) (bool, error)
	ResendForUser(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, clientIP, authRequestID string) error
	// RequestPublicResend handles an unauthenticated resend request from the sign-in screen without
	// revealing whether an account exists or needs verification.
	RequestPublicResend(ctx context.Context, rl realmentity.Realm, identifier, clientIP, authRequestID string) error
	InspectToken(ctx context.Context, rl realmentity.Realm, rawToken string) (needsPassword bool, err error)
	CompleteVerification(ctx context.Context, rl realmentity.Realm, rawToken, newPassword string) error
}

// EmailChangeUseCase manages the verified self-service e-mail change lifecycle.
type EmailChangeUseCase interface {
	CanChange(rl realmentity.Realm) bool
	GetPending(ctx context.Context, realmID, userID uuid.UUID) (*authentity.EmailChangeRequest, error)
	RequestChange(ctx context.Context, rl realmentity.Realm, sess authentity.Session, user identityentity.User, newEmail, currentPassword, mfaCode, clientIP string) (authentity.EmailChangeRequest, error)
	ResendPending(ctx context.Context, rl realmentity.Realm, userID uuid.UUID, clientIP string) (authentity.EmailChangeRequest, error)
	CancelPending(ctx context.Context, rl realmentity.Realm, userID uuid.UUID) error
	InspectConfirmToken(ctx context.Context, rl realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error)
	InspectApproveToken(ctx context.Context, rl realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error)
	// CompleteChange confirms the new address; ApproveChange confirms the current one. The change takes
	// effect with the last confirmation it requires (see EmailChangeResult.Completed).
	ApproveChange(ctx context.Context, rl realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error)
	CompleteChange(ctx context.Context, rl realmentity.Realm, rawToken string, callerSessionID *uuid.UUID) (authentity.EmailChangeResult, error)
	InspectCancelToken(ctx context.Context, rl realmentity.Realm, rawToken string) (authentity.EmailChangePreview, error)
	CancelByToken(ctx context.Context, rl realmentity.Realm, rawToken string) error
}
