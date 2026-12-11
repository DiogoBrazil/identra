package inbound

import (
	"context"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// CreateRealmParams defines inputs to create a new realm.
type CreateRealmParams struct {
	Slug        string
	DisplayName string
	Settings    realmentity.Settings
	Theme       realmentity.Theme
}

// RealmReader provides read-only realm lookup for SSR auth and OIDC handlers.
type RealmReader interface {
	GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error)
	GetBySlug(ctx context.Context, slug string) (realmentity.Realm, error)
}

// RealmUseCase defines realm lifecycle management operations.
type RealmUseCase interface {
	RealmReader
	Create(ctx context.Context, actorID *uuid.UUID, params CreateRealmParams) (realmentity.Realm, error)
	List(ctx context.Context, isGlobal bool, allowedRealmIDs []uuid.UUID, limit, offset int) ([]realmentity.Realm, error)
	Update(ctx context.Context, actorType string, actorID *uuid.UUID, params outbound.RealmUpdateParams) (realmentity.Realm, error)
	Disable(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (realmentity.Realm, error)
	Delete(ctx context.Context, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error
}
