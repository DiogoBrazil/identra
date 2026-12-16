package outbound

import (
	"context"
	"uuid"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// RealmUpdateParams defines mutable fields for an existing realm (slug is immutable).
type RealmUpdateParams struct {
	ID              uuid.UUID
	ExpectedVersion int
	DisplayName     *string
	Subtitle        *string
	Status          *realmentity.Status
	Settings        *realmentity.Settings
	Theme           *realmentity.Theme
}

// RealmRepository defines persistence operations for realms.
type RealmRepository interface {
	// CreateWithKey atomically creates the realm, its initial signing key, and its creation audit event.
	CreateWithKey(ctx context.Context, realm realmentity.Realm, key keyentity.GeneratedSigningKey, auditEvent auditentity.Event) (realmentity.Realm, error)
	GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error)
	GetBySlug(ctx context.Context, slug string) (realmentity.Realm, error)
	List(ctx context.Context, limit, offset int) ([]realmentity.Realm, error)
	ListByIDs(ctx context.Context, ids []uuid.UUID, limit, offset int) ([]realmentity.Realm, error)
	Update(ctx context.Context, params RealmUpdateParams) (realmentity.Realm, error)
	Disable(ctx context.Context, id uuid.UUID, expectedVersion int) (realmentity.Realm, error)
	// Delete atomically verifies no linked users/clients exist, deletes the realm, and records the global audit event.
	Delete(ctx context.Context, id uuid.UUID, expectedVersion int, auditEvent auditentity.Event) error
	// SetLogo stores or replaces the realm's sanitized logo and bumps the realm version.
	SetLogo(ctx context.Context, realmID uuid.UUID, expectedVersion int, logo realmentity.Logo) (realmentity.Realm, error)
	// RemoveLogo deletes the realm's logo, bumps the realm version and returns the removed digest.
	RemoveLogo(ctx context.Context, realmID uuid.UUID, expectedVersion int) (realmentity.Realm, string, error)
	// GetLogo returns the realm's logo bytes, or realm.ErrLogoNotFound.
	GetLogo(ctx context.Context, realmID uuid.UUID) (realmentity.Logo, error)
}
