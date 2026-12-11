package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

const signingKeyPurpose = "realm_signing_key"

var _ outbound.SigningKeyGenerator = (*ES256KeyGenerator)(nil)

// ES256KeyGenerator generates and decrypts realm ECDSA P-256 signing keys using an EnvelopeCipher.
type ES256KeyGenerator struct {
	cipher outbound.EnvelopeCipher
}

// NewES256KeyGenerator constructs a SigningKeyGenerator backed by cipher.
func NewES256KeyGenerator(cipher outbound.EnvelopeCipher) *ES256KeyGenerator {
	return &ES256KeyGenerator{cipher: cipher}
}

// GenerateES256Key generates an ECDSA P-256 signing key pair for a realm and encrypts
// the PKCS#8 private key using the configured EnvelopeCipher and realm AAD.
func (g *ES256KeyGenerator) GenerateES256Key(realmID string) (*keyentity.GeneratedSigningKey, error) {
	return GenerateES256Key(g.cipher, realmID)
}

// DecryptES256PrivateKey decrypts an envelope-encrypted PKCS#8 ES256 private key for realmID.
func (g *ES256KeyGenerator) DecryptES256PrivateKey(realmID string, ciphertext []byte) (*ecdsa.PrivateKey, error) {
	return DecryptES256PrivateKey(g.cipher, realmID, ciphertext)
}

// GenerateES256Key generates an ECDSA P-256 signing key pair for a realm and encrypts
// the PKCS#8 private key using the provided EnvelopeCipher and realm AAD.
func GenerateES256Key(cipher outbound.EnvelopeCipher, realmID string) (*keyentity.GeneratedSigningKey, error) {
	if cipher == nil {
		return nil, errors.New("envelope cipher is required")
	}
	if realmID == "" {
		return nil, errors.New("realmID is required")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ES256 key: %w", err)
	}

	kidBytes := make([]byte, 16)
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, fmt.Errorf("generate kid: %w", err)
	}
	kid := base64.RawURLEncoding.EncodeToString(kidBytes)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS8 private key: %w", err)
	}
	defer zeroBytes(pkcs8)

	enc, err := cipher.Encrypt(signingKeyPurpose, []byte("realm:"+realmID), pkcs8)
	if err != nil {
		return nil, fmt.Errorf("encrypt private key: %w", err)
	}

	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	priv.X.FillBytes(xBytes)
	priv.Y.FillBytes(yBytes)

	jwkBytes, err := json.Marshal(keyentity.PublicECJWK{
		Kty: "EC",
		Crv: "P-256",
		Use: "sig",
		Alg: "ES256",
		Kid: kid,
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal public JWK: %w", err)
	}

	return &keyentity.GeneratedSigningKey{
		KID:           kid,
		Algorithm:     "ES256",
		PublicJWK:     jwkBytes,
		PrivateKeyEnc: enc,
		PrivateKey:    priv,
	}, nil
}

// DecryptES256PrivateKey decrypts an envelope-encrypted PKCS#8 ES256 private key for a realm.
func DecryptES256PrivateKey(cipher outbound.EnvelopeCipher, realmID string, ciphertext []byte) (*ecdsa.PrivateKey, error) {
	if cipher == nil {
		return nil, errors.New("envelope cipher is required")
	}
	pkcs8, err := cipher.Decrypt(signingKeyPurpose, []byte("realm:"+realmID), ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt private key: %w", err)
	}
	defer zeroBytes(pkcs8)

	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("decrypted key is not an ECDSA private key")
	}
	return priv, nil
}
