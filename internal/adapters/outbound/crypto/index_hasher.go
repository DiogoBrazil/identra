package crypto

import (
	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

var _ outbound.SensitiveIndexHasher = (*HKDFIndexHasher)(nil)

// HKDFIndexHasher implements outbound.SensitiveIndexHasher by keeping the master key
// encapsulated inside the crypto adapter rather than exposing raw key bytes to use cases.
type HKDFIndexHasher struct {
	masterKey []byte
}

// NewHKDFIndexHasher creates a realm-scoped keyed index hasher.
func NewHKDFIndexHasher(masterKey []byte) *HKDFIndexHasher {
	copied := make([]byte, len(masterKey))
	copy(copied, masterKey)
	return &HKDFIndexHasher{masterKey: copied}
}

func (h *HKDFIndexHasher) DeriveIndexValue(realmID, attrID uuid.UUID, normalizedValue string) (string, error) {
	return identityentity.DeriveSensitiveIndexValue(h.masterKey, realmID, attrID, normalizedValue)
}
