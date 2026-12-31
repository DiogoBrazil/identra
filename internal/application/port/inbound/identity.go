package inbound

import (
	"context"
	"uuid"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// CreateUserOptions configures optional flags when creating a realm user.
type CreateUserOptions struct {
	EmailVerified bool
	// RawAvatar optionally attaches a profile photo atomically during user creation.
	RawAvatar []byte
}

// UserUpdate describes a change to a realm user. A changed realm e-mail address loses its
// verification unless EmailVerified states otherwise.
type UserUpdate struct {
	// Attributes is the profile patch; a nil value removes the attribute.
	Attributes map[string]any
	// EmailVerified, when set, marks the e-mail verified or unverified. With no Attributes the
	// profile is left unchanged.
	EmailVerified *bool
	// SelfEdit restricts the patch to attributes editable by the user.
	SelfEdit bool
}

// UserUpdateResult is the user after an update.
type UserUpdateResult struct {
	User identityentity.User
	// VerificationNeeded reports a changed e-mail address left unverified: it should get a new link.
	VerificationNeeded bool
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
	UpdateUser(ctx context.Context, rl realmentity.Realm, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, upd UserUpdate) (UserUpdateResult, error)
	SetEmailVerified(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, verified bool) (identityentity.User, error)
	DisableUser(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) (identityentity.User, error)
	DeleteUser(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int) error
	LookupByLoginIdentifier(ctx context.Context, realmID uuid.UUID, rawIdentifier string) (identityentity.User, error)
}

// UserAvatarUseCase manages user profile photo reads, uploads, and removals.
type UserAvatarUseCase interface {
	GetUserAvatar(ctx context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error)
	GetUserAvatarByPublicToken(ctx context.Context, realmID uuid.UUID, publicToken string) (identityentity.Avatar, error)
	SetUserAvatar(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, raw []byte, selfEdit bool) (identityentity.User, error)
	RemoveUserAvatar(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, userID uuid.UUID, expectedVersion int, selfEdit bool) (identityentity.User, error)
}
