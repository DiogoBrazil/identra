package inbound

import (
	"context"

	"github.com/google/uuid"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

// CreateUserOptions configures optional flags when creating a realm user.
type CreateUserOptions struct {
	EmailVerified bool
}

// IdentityUseCase defines dynamic user schema and realm user directory operations.
type IdentityUseCase interface {
	CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, def identityentity.SchemaDefinition) (identityentity.SchemaVersion, error)
	PublishSchema(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, versionNumber int) (identityentity.SchemaVersion, identityentity.SchemaImpactReport, error)
	GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error)

	CreateUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string) (identityentity.User, error)
	CreateUserWithOptions(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, attrs map[string]any, password string, opts CreateUserOptions) (identityentity.User, error)
	GetUser(ctx context.Context, realmID, userID uuid.UUID) (identityentity.User, error)
	ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int, maskSensitive bool) ([]identityentity.User, error)
	UpdateUserProfile(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, patchAttrs map[string]any, isSelfEdit bool) (identityentity.User, error)
	SetEmailVerified(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, verified bool) (identityentity.User, error)
	DisableUser(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) (identityentity.User, error)
	DeleteUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) error
	LookupByLoginIdentifier(ctx context.Context, realmID uuid.UUID, rawIdentifier string) (identityentity.User, error)
}
