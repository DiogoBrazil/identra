package outbound

import (
	"context"
	"crypto/ecdsa"

	"github.com/google/uuid"

	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
)

// LogoutNotifier delivers back-channel logout notifications once session termination has committed.
type LogoutNotifier interface {
	NotifyLogout(ctx context.Context, realmID uuid.UUID, realmSlug string, targets []authentity.LogoutTarget)
}

// BackChannelLogoutDispatcher dispatches signed OIDC Back-Channel Logout tokens to relying parties.
type BackChannelLogoutDispatcher interface {
	Dispatch(ctx context.Context, targetURI, logoutToken string) error
	SignLogoutToken(issuer, clientID, subject, sid string, kid string, priv *ecdsa.PrivateKey) (string, error)
}
