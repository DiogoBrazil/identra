package outbound

import (
	"context"
	"encoding/json"
	"uuid"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

// UniqueReindexer builds updated unique attribute entries for an existing user when publishing a schema.
type UniqueReindexer func(user identityentity.User) ([]identityentity.UniqueAttributeEntry, error)

// LoginCandidate represents a normalized identifier candidate for user login lookup.
type LoginCandidate struct {
	AttributeID uuid.UUID
	Value       string
}

// IdentityRepository defines realm-isolated persistence for user schemas, users, and unique attributes.
type IdentityRepository interface {
	CreateSchemaDraft(ctx context.Context, realmID uuid.UUID, def identityentity.SchemaDefinition, jsonSchema json.RawMessage) (identityentity.SchemaVersion, error)
	GetPublishedSchema(ctx context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error)
	GetSchemaVersion(ctx context.Context, realmID uuid.UUID, versionNumber int) (identityentity.SchemaVersion, error)
	CountUsers(ctx context.Context, realmID uuid.UUID) (int64, error)
	PublishSchema(ctx context.Context, realmID uuid.UUID, versionNumber, expectedPublished int, reindex UniqueReindexer) (identityentity.SchemaVersion, error)

	CreateUser(ctx context.Context, realmID uuid.UUID, user identityentity.User, uniqueEntries []identityentity.UniqueAttributeEntry, passwordHash string) (identityentity.User, error)
	GetUserByID(ctx context.Context, realmID, userID uuid.UUID) (identityentity.User, error)
	ListUsers(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]identityentity.User, error)
	UpdateUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []identityentity.UniqueAttributeEntry) (identityentity.User, error)
	DisableUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int) (identityentity.User, error)
	DeleteUser(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int) error
	FindByLoginIdentifier(ctx context.Context, realmID uuid.UUID, version int, candidates []LoginCandidate) (identityentity.User, error)
	SetEmailVerified(ctx context.Context, realmID, userID uuid.UUID, verified bool) (identityentity.User, error)
}

// UserAvatarRepository defines realm-isolated persistence for sanitized user profile photos.
type UserAvatarRepository interface {
	CreateUserWithAvatar(ctx context.Context, realmID uuid.UUID, user identityentity.User, uniqueEntries []identityentity.UniqueAttributeEntry, passwordHash string, avatar identityentity.Avatar) (identityentity.User, error)
	GetAvatar(ctx context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error)
	GetAvatarByPublicToken(ctx context.Context, realmID uuid.UUID, publicToken string) (identityentity.Avatar, error)
	SetAvatar(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int, avatar identityentity.Avatar) (identityentity.User, error)
	RemoveAvatar(ctx context.Context, realmID, userID uuid.UUID, expectedVersion int) (identityentity.User, string, error)
}
