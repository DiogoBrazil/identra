package outbound

import (
	"context"
	"time"

	"github.com/google/uuid"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
)

// AdminRepository defines persistence for the separated administrative domain.
type AdminRepository interface {
	HasAnyGlobalAdmin(ctx context.Context) (bool, error)
	CreateInitialGlobalAdmin(ctx context.Context, admin adminentity.Administrator) (adminentity.Administrator, error)
	GetByEmail(ctx context.Context, email string) (adminentity.Administrator, error)
	GetByID(ctx context.Context, id uuid.UUID) (adminentity.Administrator, error)
	ListRealmMemberships(ctx context.Context, adminID uuid.UUID) ([]uuid.UUID, error)
	AssignRealmAdmin(ctx context.Context, adminID, realmID uuid.UUID) error
	DisableOrDemoteAdmin(ctx context.Context, targetID uuid.UUID, disable, demoteGlobal bool) (adminentity.Administrator, error)
	CreateSession(ctx context.Context, session adminentity.Session) error
	GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (adminentity.Session, adminentity.Administrator, []uuid.UUID, error)
	TouchSession(ctx context.Context, sessionID uuid.UUID, newIdleExpiry time.Time) error
	RevokeSession(ctx context.Context, sessionID uuid.UUID) error
	// SavePendingTOTP stores a candidate TOTP secret; an active secret keeps working until confirmation.
	SavePendingTOTP(ctx context.Context, adminID uuid.UUID, secretEnc []byte) error
	// ActivateTOTP promotes confirmedEnc, if it is still the pending secret, and records step as used.
	// The session sessionID is marked MFA-verified and every other session of the administrator is
	// revoked. It returns ErrMFANotPending when the pending secret changed or is gone.
	ActivateTOTP(ctx context.Context, adminID, sessionID uuid.UUID, confirmedEnc []byte, step int64) error
	// DisableTOTP removes the active and pending secrets.
	DisableTOTP(ctx context.Context, adminID uuid.UUID) error
	// ConsumeTOTPStep records step as used, or returns ErrMFACodeReused if it is not newer than the last one.
	ConsumeTOTPStep(ctx context.Context, adminID uuid.UUID, step int64) error
}
