// Package key defines pure domain models for realm signing keys and key rotation lifecycle.
package key

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"time"
	"uuid"
)

// Status represents the lifecycle state of a realm's signing key.
type Status string

const (
	StatusActive     Status = "active"
	StatusVerifyOnly Status = "verify_only"
	StatusRevoked    Status = "revoked"
)

// RotationMode distinguishes scheduled non-disruptive rotation from emergency revocation.
type RotationMode string

const (
	RotationPeriodic  RotationMode = "periodic"
	RotationEmergency RotationMode = "emergency"
)

// MaxGracePeriod bounds how long a rotated-out key keeps verifying tokens.
const MaxGracePeriod = 7 * 24 * time.Hour

// ErrInvalidRotation reports an invalid key rotation request.
var ErrInvalidRotation = errors.New("invalid key rotation request")

// GeneratedSigningKey represents a freshly generated asymmetric signing key pair
// with an encrypted private key for storage and a public JWK for JWKS.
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

// RealmKeyMetadata exposes public key metadata (never encrypted private key bytes).
type RealmKeyMetadata struct {
	ID         uuid.UUID       `json:"id"`
	RealmID    uuid.UUID       `json:"realm_id"`
	KID        string          `json:"kid"`
	Algorithm  string          `json:"algorithm"`
	Status     Status          `json:"status"`
	PublicJWK  json.RawMessage `json:"public_jwk"`
	KeyVersion int             `json:"key_version"`
	ExpiresAt  *time.Time      `json:"expires_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}
