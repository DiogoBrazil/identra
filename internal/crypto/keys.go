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
)

const signingKeyPurpose = "realm_signing_key"

// GeneratedSigningKey represents a freshly generated asymmetric signing key pair
// with an encrypted private key for database storage and a public JWK for JWKS.
type GeneratedSigningKey struct {
	KID           string
	Algorithm     string
	PublicJWK     json.RawMessage
	PrivateKeyEnc []byte
	PrivateKey    *ecdsa.PrivateKey
}

// PublicECJWK represents the public fields of an ECDSA P-256 JWK (never containing D).
type PublicECJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// GenerateES256Key generates an ECDSA P-256 signing key pair for a realm and encrypts
// the PKCS#8 private key using the provided EnvelopeCipher and realm AAD.
func GenerateES256Key(cipher *EnvelopeCipher, realmID string) (*GeneratedSigningKey, error) {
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

	jwkBytes, err := json.Marshal(PublicECJWK{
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

	return &GeneratedSigningKey{
		KID:           kid,
		Algorithm:     "ES256",
		PublicJWK:     jwkBytes,
		PrivateKeyEnc: enc,
		PrivateKey:    priv,
	}, nil
}

// DecryptES256PrivateKey decrypts and parses a stored PKCS#8 ES256 private key.
func DecryptES256PrivateKey(cipher *EnvelopeCipher, realmID string, enc []byte) (*ecdsa.PrivateKey, error) {
	if cipher == nil {
		return nil, errors.New("envelope cipher is required")
	}
	pkcs8, err := cipher.Decrypt(signingKeyPurpose, []byte("realm:"+realmID), enc)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(pkcs8)

	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("decrypted key is not an ECDSA private key")
	}
	return ecKey, nil
}
