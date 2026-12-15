package inbound

import (
	"context"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

// KeyUseCase manages realm signing key inspection/rotation and offline master key rotation.
type KeyUseCase interface {
	ListRealmKeys(ctx context.Context, realmID uuid.UUID) ([]keyentity.RealmKeyMetadata, error)
	RotateRealmKey(ctx context.Context, realmID uuid.UUID, actorID *uuid.UUID, mode keyentity.RotationMode, gracePeriod time.Duration) (keyentity.RealmKeyMetadata, error)
	RotateMasterKey(ctx context.Context, oldCipher, newCipher outbound.EnvelopeCipher, hasher outbound.SensitiveIndexHasher) error
}
