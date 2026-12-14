package inbound

import (
	"context"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// CreateRealmParams defines inputs to create a new realm.
type CreateRealmParams struct {
	Slug        string
	DisplayName string
	Subtitle    string
	Settings    realmentity.Settings
	Theme       realmentity.Theme
}

// RealmReader provides read-only realm lookup for SSR auth and OIDC handlers.
type RealmReader interface {
	GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error)
	GetBySlug(ctx context.Context, slug string) (realmentity.Realm, error)
}

// RealmLogoReader serves a realm's logo bytes to the public sign-in pages.
type RealmLogoReader interface {
	GetLogo(ctx context.Context, realmID uuid.UUID) (realmentity.Logo, error)
}

// RealmUseCase defines realm lifecycle management operations.
type RealmUseCase interface {
	RealmReader
	Create(ctx context.Context, actorID *uuid.UUID, params CreateRealmParams) (realmentity.Realm, error)
	List(ctx context.Context, isGlobal bool, allowedRealmIDs []uuid.UUID, limit, offset int) ([]realmentity.Realm, error)
	Update(ctx context.Context, actorType string, actorID *uuid.UUID, params outbound.RealmUpdateParams) (realmentity.Realm, error)
	Disable(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (realmentity.Realm, error)
	Delete(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error
	RealmLogoReader
	// SetLogo sanitizes raw and stores it as the realm logo, replacing any previous one.
	SetLogo(ctx context.Context, actorType string, actorID *uuid.UUID, realmID uuid.UUID, expectedVersion int, raw []byte) (realmentity.Realm, error)
	// RemoveLogo deletes the realm logo; the sign-in pages fall back to the default mark.
	RemoveLogo(ctx context.Context, actorType string, actorID *uuid.UUID, realmID uuid.UUID, expectedVersion int) (realmentity.Realm, error)
}
