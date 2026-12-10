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
}
