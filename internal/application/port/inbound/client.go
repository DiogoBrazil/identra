package inbound

import (
	"context"
	"encoding/json"
	"time"
	"uuid"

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

// CreateClientResult contains the created client. Confidential clients authenticate with registered public keys.
type CreateClientResult struct {
	Client cliententity.Client `json:"client"`
}

// RegisterClientKeyParams defines inputs to register an asymmetric public key for a confidential client.
type RegisterClientKeyParams struct {
	ClientRefID uuid.UUID
	Purpose     cliententity.KeyPurpose
	KID         string
	PublicJWK   json.RawMessage
	Description string
	NotBefore   *time.Time
	ExpiresAt   *time.Time
}

// ClientUseCase defines realm-isolated OAuth/OIDC client management and asymmetric key registration.
// actorType names who acts in the audit trail (audit.ActorAdministrator, audit.ActorClient).
type ClientUseCase interface {
	SetCredentialDelegation(ctx context.Context, realmID, actorID, targetID uuid.UUID, granted bool) error
	ListCredentialDelegates(ctx context.Context, realmID, actorID uuid.UUID) ([]cliententity.CredentialDelegate, error)
	CanManageCredentials(ctx context.Context, realmID, actorID uuid.UUID) (bool, error)
	Create(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params CreateClientParams) (CreateClientResult, error)
	GetByID(ctx context.Context, realmID, id uuid.UUID) (cliententity.Client, error)
	GetByClientID(ctx context.Context, realmID uuid.UUID, clientID string) (cliententity.Client, error)
	List(ctx context.Context, realmID uuid.UUID, limit, offset int) ([]cliententity.Client, error)
	Update(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error)
	Disable(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) (cliententity.Client, error)
	Delete(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, id uuid.UUID, expectedVersion int) error
	RegisterPublicKey(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, params RegisterClientKeyParams) (cliententity.ClientPublicKey, error)
	ListPublicKeys(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, clientRefID uuid.UUID) ([]cliententity.ClientPublicKey, error)
	RevokePublicKey(ctx context.Context, realmID uuid.UUID, actorType string, actorID *uuid.UUID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error)
}
