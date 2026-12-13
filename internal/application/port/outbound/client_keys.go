package outbound

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"time"
	"uuid"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// ValidatedClientJWK holds a validated ECDSA P-256 public JWK and its RFC 7638 SHA-256 thumbprint.
type ValidatedClientJWK struct {
	CanonicalJWK  json.RawMessage
	Thumbprint    []byte
	ThumbprintJKT string
	PublicKey     *ecdsa.PublicKey
}

// ClientPublicKeyValidator strictly validates ECDSA P-256 public JWKs for client registration.
type ClientPublicKeyValidator interface {
	ValidatePublicJWK(purpose cliententity.KeyPurpose, kid string, rawJWK []byte) (ValidatedClientJWK, error)
}

// ClientPublicKeyRepository persists and resolves confidential client public keys under RLS.
type ClientPublicKeyRepository interface {
	LockClientForDeletion(ctx context.Context, realmID, clientID uuid.UUID) error
	RequireCredentialAuthority(ctx context.Context, realmID, administratorID uuid.UUID, globalOnly bool) error
	SetCredentialDelegation(ctx context.Context, realmID, administratorID uuid.UUID, granted bool) error
	ListCredentialDelegates(ctx context.Context, realmID uuid.UUID) ([]cliententity.CredentialDelegate, error)
	RegisterPublicKey(ctx context.Context, key cliententity.ClientPublicKey) (cliententity.ClientPublicKey, error)
	ListPublicKeys(ctx context.Context, realmID, clientRefID uuid.UUID) ([]cliententity.ClientPublicKey, error)
	GetPublicKey(ctx context.Context, realmID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error)
	RevokePublicKey(ctx context.Context, realmID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error)
	LookupActivePublicKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) (*ecdsa.PublicKey, uuid.UUID, []byte, error)
	// AcceptWithActiveKey verifies a request with an active key and consumes its replay identifier
	// atomically on a single connection; verify must be pure computation (no I/O).
	AcceptWithActiveKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string, verify func(pub *ecdsa.PublicKey, clientRefID uuid.UUID) (oidcentity.ReplayItem, error)) (clientRefID uuid.UUID, thumbprint []byte, err error)
	HasThumbprintInRealm(ctx context.Context, realmID uuid.UUID, thumbprint []byte) (bool, error)
}

// ReplayStore atomically consumes single-use credential identifiers (jti, HTTP Signature nonce).
type ReplayStore interface {
	Consume(ctx context.Context, realmID uuid.UUID, items ...oidcentity.ReplayItem) error
}

// DPoPNonceStore issues and validates short-lived server DPoP nonces bound to a realm, role, and JKT.
type DPoPNonceStore interface {
	Issue(ctx context.Context, realmID uuid.UUID, role oidcentity.DPoPNonceRole, jkt string, ttl time.Duration) (string, error)
	Verify(ctx context.Context, realmID uuid.UUID, role oidcentity.DPoPNonceRole, jkt, rawNonce string) (bool, error)
}

// IdempotencyStore persists management API mutation results atomically with their side effects.
type IdempotencyStore interface {
	Claim(ctx context.Context, realmID, actorClientRefID uuid.UUID, operation, idempotencyKey string, requestDigest []byte) (*oidcentity.IdempotentResponse, error)
	Complete(ctx context.Context, realmID, actorClientRefID uuid.UUID, operation, idempotencyKey string, resp oidcentity.IdempotentResponse, ttl time.Duration) error
}
