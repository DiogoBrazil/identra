package outbound

import (
	"context"

	"github.com/google/uuid"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// RealmLookup resolves an active realm from its URL slug for OIDC routing.
type RealmLookup interface {
	GetActiveBySlug(ctx context.Context, slug string) (oidcentity.RealmInfo, error)
}

// AuthFlowStore abstracts OIDC authorization request and user consent persistence for the SSR auth UI.
type AuthFlowStore interface {
	GetPendingAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) (oidcentity.PendingAuthRequest, error)
	HasConsentedScopes(ctx context.Context, realmID, userID, clientRefID uuid.UUID, requiredScopes []string) (bool, error)
	CompleteAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string, session authentity.Session, saveConsent bool) error
	CancelAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) error
}
