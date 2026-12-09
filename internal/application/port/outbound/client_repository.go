package outbound

import (
	"context"
	"time"

	"github.com/google/uuid"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

// ClientUpdateParams defines mutable fields for an existing OAuth/OIDC client.
type ClientUpdateParams struct {
	ID                     uuid.UUID
	ExpectedVersion        int
	Name                   *string
	Description            *string
	Status                 *cliententity.Status
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedOrigins         []string
	Audiences              []string
	AllowedScopes          []string
	DefaultScopes          []string
	BackChannelLogoutURI   *string
	Settings               *cliententity.Settings
}

// ClientRepository defines realm-isolated persistence for OAuth/OIDC clients and secrets.
type ClientRepository interface {
	Create(ctx context.Context, c cliententity.Client, initialSecretHash string) (cliententity.Client, error)
	GetByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error)
	GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error)
	List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]cliententity.Client, error)
	Update(ctx context.Context, realmID uuid.UUID, params ClientUpdateParams) (cliententity.Client, error)
	Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int) (cliententity.Client, error)
	Delete(ctx context.Context, realmID, id uuid.UUID, expectedVersion int) error
	RotateSecret(ctx context.Context, realmID, clientRefID uuid.UUID, newSecretHash, desc string, prevExpiresAt *time.Time) error
	ListActiveSecretHashes(ctx context.Context, realmID uuid.UUID, clientID string) ([]string, error)
}
