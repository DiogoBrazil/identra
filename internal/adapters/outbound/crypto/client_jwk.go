package crypto

import (
	"encoding/json"
	"fmt"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	"github.com/DiogoBrazil/identra/internal/shared/secjson"
)

var _ outbound.ClientPublicKeyValidator = (*ClientPublicKeyValidator)(nil)

// ClientPublicKeyValidator validates confidential client P-256 public JWKs.
type ClientPublicKeyValidator struct{}

// NewClientPublicKeyValidator creates a strict P-256 public JWK validator.
func NewClientPublicKeyValidator() *ClientPublicKeyValidator {
	return &ClientPublicKeyValidator{}
}

type canonicalPublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg,omitempty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ValidatePublicJWK validates rawJWK for purpose and kid, returning a canonical JWK and RFC 7638 thumbprint.
func (v *ClientPublicKeyValidator) ValidatePublicJWK(purpose cliententity.KeyPurpose, kid string, rawJWK []byte) (outbound.ValidatedClientJWK, error) {
	if !cliententity.IsValidPurpose(purpose) {
		return outbound.ValidatedClientJWK{}, fmt.Errorf("%w: unsupported purpose %q", cliententity.ErrInvalidClientKey, purpose)
	}
	if err := cliententity.ValidateKID(kid); err != nil {
		return outbound.ValidatedClientJWK{}, err
	}
	parsed, err := secjson.ParseStrictP256PublicJWK(rawJWK)
	if err != nil {
		return outbound.ValidatedClientJWK{}, fmt.Errorf("%w: %v", cliententity.ErrInvalidClientKey, err)
	}
	if parsed.KID != "" && parsed.KID != kid {
		return outbound.ValidatedClientJWK{}, fmt.Errorf("%w: jwk kid %q does not match registered kid %q", cliententity.ErrInvalidClientKey, parsed.KID, kid)
	}

	var canonicalAlg string
	switch purpose {
	case cliententity.KeyPurposeClientAuth:
		if parsed.Alg != "" && parsed.Alg != "ES256" {
			return outbound.ValidatedClientJWK{}, fmt.Errorf("%w: incompatible alg %q for client_auth", cliententity.ErrInvalidClientKey, parsed.Alg)
		}
		canonicalAlg = "ES256"
	case cliententity.KeyPurposeHTTPSignature:
		if parsed.Alg != "" && parsed.Alg != "ecdsa-p256-sha256" && parsed.Alg != "ES256" {
			return outbound.ValidatedClientJWK{}, fmt.Errorf("%w: incompatible alg %q for http_signature", cliententity.ErrInvalidClientKey, parsed.Alg)
		}
		canonicalAlg = "ecdsa-p256-sha256"
	}

	canonBytes, err := json.Marshal(canonicalPublicJWK{
		Kty: "EC",
		Crv: "P-256",
		Kid: kid,
		Use: "sig",
		Alg: canonicalAlg,
		X:   parsed.X,
		Y:   parsed.Y,
	})
	if err != nil {
		return outbound.ValidatedClientJWK{}, err
	}

	return outbound.ValidatedClientJWK{
		CanonicalJWK:  canonBytes,
		Thumbprint:    parsed.Thumbprint,
		ThumbprintJKT: parsed.ThumbprintJKT,
		PublicKey:     parsed.PublicKey,
	}, nil
}
