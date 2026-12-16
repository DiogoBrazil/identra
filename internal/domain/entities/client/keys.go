package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
	"uuid"
)

// KeyPurpose defines the cryptographic usage for a confidential client's registered public key.
type KeyPurpose string

const (
	KeyPurposeClientAuth    KeyPurpose = "client_auth"
	KeyPurposeHTTPSignature KeyPurpose = "http_signature"
)

// PublicKeyStatus represents the lifecycle state of a registered client public key.
type PublicKeyStatus string

const (
	PublicKeyActive  PublicKeyStatus = "active"
	PublicKeyPending PublicKeyStatus = "pending"
	PublicKeyExpired PublicKeyStatus = "expired"
	PublicKeyRevoked PublicKeyStatus = "revoked"
)

var (
	kidRegexp = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	jktRegexp = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

	ErrClientKeyNotFound           = errors.New("client public key not found")
	ErrClientKeyConflict           = errors.New("client public key kid already exists for this purpose")
	ErrClientKeyMaterialReused     = errors.New("client public key material is already registered in this realm")
	ErrInvalidClientKey            = errors.New("invalid client public key")
	ErrPublicClientKeysUnsupported = errors.New("public clients cannot register asymmetric client keys")
)

type CredentialDelegate struct {
	AdministratorID uuid.UUID `json:"administrator_id"`
	Email           string    `json:"email"`
	Granted         bool      `json:"granted"`
}

var ErrCredentialAuthority = errors.New("client credential authority required")
var ErrRealmMemberNotFound = errors.New("realm administrator membership not found")

// ClientPublicKey represents a validated P-256 public key registered for a confidential client.
type ClientPublicKey struct {
	ID            uuid.UUID       `json:"id"`
	RealmID       uuid.UUID       `json:"realm_id"`
	ClientRefID   uuid.UUID       `json:"client_ref_id"`
	Purpose       KeyPurpose      `json:"purpose"`
	KID           string          `json:"kid"`
	PublicJWK     json.RawMessage `json:"public_jwk"`
	Thumbprint    []byte          `json:"-"`
	ThumbprintJKT string          `json:"thumbprint_jkt"`
	Description   string          `json:"description,omitempty"`
	NotBefore     *time.Time      `json:"not_before,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
	RevokedAt     *time.Time      `json:"revoked_at,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	Status        PublicKeyStatus `json:"status"`
}

// ComputeStatus derives the key lifecycle status at instant now.
func (k ClientPublicKey) ComputeStatus(now time.Time) PublicKeyStatus {
	if k.RevokedAt != nil {
		return PublicKeyRevoked
	}
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return PublicKeyExpired
	}
	if k.NotBefore != nil && now.Before(*k.NotBefore) {
		return PublicKeyPending
	}
	return PublicKeyActive
}

// IsValidPurpose reports whether p is a supported client public key purpose.
func IsValidPurpose(p KeyPurpose) bool {
	return p == KeyPurposeClientAuth || p == KeyPurposeHTTPSignature
}

// ValidateKID enforces safe key identifier syntax.
func ValidateKID(kid string) error {
	if !kidRegexp.MatchString(kid) {
		return fmt.Errorf("%w: kid must match ^[A-Za-z0-9._-]{1,128}$", ErrInvalidClientKey)
	}
	return nil
}

// ValidateDPoPJKT verifies that jkt is a 43-character unpadded base64url SHA-256 thumbprint.
func ValidateDPoPJKT(jkt string) bool {
	return jktRegexp.MatchString(jkt)
}
