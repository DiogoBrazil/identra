package outbound

import (
	"context"
	"time"
	"uuid"

	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

// KeyStoreRepository manages realm signing key inspection and rotation.
type KeyStoreRepository interface {
	ListRealmKeys(ctx context.Context, realmID uuid.UUID) ([]keyentity.RealmKeyMetadata, error)
	RotateRealmKey(ctx context.Context, realmID uuid.UUID, newKey keyentity.GeneratedSigningKey, mode keyentity.RotationMode, gracePeriod time.Duration) (keyentity.RealmKeyMetadata, error)
}

// MasterKeyRotator re-encrypts all envelope-encrypted secrets across realms and administrators
// when rotating the instance Master Key offline.
type MasterKeyRotator interface {
	RotateMasterKey(ctx context.Context, oldCipher, newCipher EnvelopeCipher, hasher SensitiveIndexHasher) error
}
