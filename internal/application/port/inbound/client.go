package inbound

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

// CreateClientParams defines inputs to register a new OAuth/OIDC client.
type CreateClientParams struct {
	ClientID               string
	Name                   string
	Description            string
	ClientType             cliententity.ClientType
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedOrigins         []string
	Audiences              []string
	AllowedScopes          []string
	DefaultScopes          []string
	BackChannelLogoutURI   string
	Settings               *cliententity.Settings
}

// CreateClientResult contains the created client and, for confidential clients, the one-time plain secret.
type CreateClientResult struct {
	Client      cliententity.Client `json:"client"`
	PlainSecret string              `json:"client_secret,omitempty"`
}

// ClientUseCase defines realm-isolated OAuth/OIDC client management and secret verification.
// actorType names who acts in the audit trail (audit.ActorAdministrator, audit.ActorClient).
type ClientUseCase interface {
	Create(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params CreateClientParams) (CreateClientResult, error)
	GetByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error)
	GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error)
	List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]cliententity.Client, error)
	Update(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error)
	Disable(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (cliententity.Client, error)
	Delete(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error
	RotateSecret(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, clientRefID uuid.UUID, gracePeriod time.Duration) (string, error)
	VerifySecret(ctx context.Context, realmID uuid.UUID, clientID, plainSecret string) error
}
