package inbound

import (
	"context"

	"github.com/google/uuid"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
)

// AdminLoginResult returns opaque one-time session and CSRF tokens along with the authenticated actor.
type AdminLoginResult struct {
	RawSessionToken string
	RawCSRFToken    string
	Actor           adminentity.SessionActor
}

// ServerInfo exposes non-secret instance metadata for the Admin SPA.
type ServerInfo struct {
	PublicBaseURL         string `json:"public_base_url"`
	PasswordResetDelivery bool   `json:"password_reset_delivery"`
}

// AdminUseCase defines administrative authentication, session, bootstrap, and authorization operations.
type AdminUseCase interface {
	BootstrapGlobalAdmin(ctx context.Context, email, password string) (adminentity.Administrator, error)
	Authenticate(ctx context.Context, email, password, totpCode, clientIP string) (AdminLoginResult, error)
	ValidateSession(ctx context.Context, rawToken string) (adminentity.SessionActor, error)
	VerifyCSRF(actor adminentity.SessionActor, presentedToken string) bool
	Logout(ctx context.Context, actor adminentity.SessionActor) error
	DisableOrDemoteAdmin(ctx context.Context, actor adminentity.SessionActor, targetID uuid.UUID, disable, demoteGlobal bool) (adminentity.Administrator, error)
	AuthorizeGlobal(actor adminentity.SessionActor) error
	AuthorizeRealm(actor adminentity.SessionActor, realmID uuid.UUID) error
	// MFAStatus reports whether TOTP is active and whether an enrollment awaits confirmation.
	MFAStatus(ctx context.Context, actor adminentity.SessionActor) (AdminMFAStatus, error)
	// EnrollMFA starts (or restarts) a TOTP enrollment for the signed-in administrator.
	// While a factor is active, code must be a current code from it.
	EnrollMFA(ctx context.Context, actor adminentity.SessionActor, password, code string) (AdminMFAEnrollment, error)
	// MFAEnrollmentQR renders the pending enrollment's provisioning URI as a PNG QR code.
	MFAEnrollmentQR(ctx context.Context, actor adminentity.SessionActor) ([]byte, error)
	// ConfirmMFA activates the pending enrollment with a code from the new authenticator.
	ConfirmMFA(ctx context.Context, actor adminentity.SessionActor, code string) error
	// DisableMFA turns TOTP off after proving both the password and a current code.
	DisableMFA(ctx context.Context, actor adminentity.SessionActor, password, code string) error
}

// AdminMFAStatus describes the signed-in administrator's second factor.
type AdminMFAStatus struct {
	Enabled bool `json:"enabled"`
	Pending bool `json:"pending"`
}

// AdminMFAEnrollment is a pending TOTP enrollment shown once to the administrator.
type AdminMFAEnrollment struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"otpauth_uri"`
}
