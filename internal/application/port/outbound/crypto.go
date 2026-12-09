package outbound

import (
	"context"
	"crypto/ecdsa"
	"time"

	"github.com/google/uuid"

	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

// PasswordHasher abstracts password hashing and constant-time verification.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, encodedHash string) (bool, error)
	VerifyDummy(ctx context.Context, password string)
	NeedsRehash(encodedHash string) bool
}

// EnvelopeCipher abstracts authenticated symmetric encryption with purpose separation and AAD.
type EnvelopeCipher interface {
	Encrypt(purpose string, aad, plaintext []byte) ([]byte, error)
	Decrypt(purpose string, aad, ciphertext []byte) ([]byte, error)
	Reencrypt(purpose string, aad, ciphertext []byte, next EnvelopeCipher) ([]byte, error)
}

// SigningKeyGenerator creates and decrypts realm asymmetric signing keys.
type SigningKeyGenerator interface {
	GenerateES256Key(realmID string) (*keyentity.GeneratedSigningKey, error)
	DecryptES256PrivateKey(realmID string, ciphertext []byte) (*ecdsa.PrivateKey, error)
}

// TOTPProvider abstracts TOTP secret generation, code verification, and QR code rendering.
type TOTPProvider interface {
	Generate(issuer, accountName string) (secret string, provisioningURI string, err error)
	ValidateAt(code, secret string, now time.Time) (matchedTimestep int64, ok bool)
	RenderQRPNG(provisioningURI string, width, height int) ([]byte, error)
}

// SensitiveIndexHasher derives deterministic, realm-scoped keyed hashes for sensitive unique attributes.
type SensitiveIndexHasher interface {
	DeriveIndexValue(realmID, attrID uuid.UUID, normalizedValue string) (string, error)
}
