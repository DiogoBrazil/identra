package httpsec

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/shared/secjson"
)

const (
	ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	ClientAssertionJWTType       = "client-authentication+jwt"
	MaxClientAssertionBytes      = 8 << 10
	MaxClientAssertionLifetime   = 60 * time.Second
	ClientAssertionClockSkew     = 5 * time.Second
	MaxAssertionJTILength        = 256
)

var (
	// ErrInvalidClientAssertion indicates a rejected private_key_jwt client authentication attempt.
	ErrInvalidClientAssertion = errors.New("invalid client assertion")
)

// ClientKeyLookup resolves active client public keys and realm-wide key thumbprints.
type ClientKeyLookup interface {
	LookupActivePublicKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) (*ecdsa.PublicKey, uuid.UUID, []byte, error)
	// AcceptWithActiveKey locks the active key, runs verify (CPU only), and consumes the returned
	// replay identifier in one transaction on one connection. It returns ErrClientKeyNotFound,
	// oidcentity.ErrReplayDetected, verify's own error, or a wrapped ErrPersistenceUnavailable.
	AcceptWithActiveKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string, verify func(pub *ecdsa.PublicKey, clientRefID uuid.UUID) (oidcentity.ReplayItem, error)) (clientRefID uuid.UUID, thumbprint []byte, err error)
	HasThumbprintInRealm(ctx context.Context, realmID uuid.UUID, thumbprint []byte) (bool, error)
}

// AuthenticatedClient describes a confidential client verified via private_key_jwt.
type AuthenticatedClient struct {
	ClientRefID   uuid.UUID
	ClientID      string
	KeyID         string
	KeyThumbprint []byte
}

// VerifyAssertionInput carries the parameters extracted from an OAuth back-channel request.
type VerifyAssertionInput struct {
	RealmID         uuid.UUID
	Issuer          string
	FormClientID    string
	AssertionType   string
	Assertion       string
	HasBasicAuth    bool
	HasClientSecret bool
}

// ClientAssertionVerifier verifies RFC 7523 + RFC 10070 private_key_jwt assertions
// with strict header typing, exclusive issuer audience, bounded lifetime, and atomic jti replay protection.
type ClientAssertionVerifier struct {
	keys ClientKeyLookup
	now  func() time.Time
}

// NewClientAssertionVerifier builds a ClientAssertionVerifier. The key lookup also records the
// assertion jti, so key resolution and replay consumption share one connection.
func NewClientAssertionVerifier(keys ClientKeyLookup) *ClientAssertionVerifier {
	return &ClientAssertionVerifier{
		keys: keys,
		now:  func() time.Time { return time.Now().UTC() },
	}
}

// WithClock overrides the clock (for deterministic tests).
func (v *ClientAssertionVerifier) WithClock(now func() time.Time) *ClientAssertionVerifier {
	v.now = now
	return v
}

var disallowedAssertionHeaders = []string{"jku", "x5u", "jwk", "x5c", "crit", "b64"}

// Verify authenticates a confidential client using a single-use ES256 client-authentication+jwt assertion.
func (v *ClientAssertionVerifier) Verify(ctx context.Context, in VerifyAssertionInput) (AuthenticatedClient, error) {
	if in.HasBasicAuth || in.HasClientSecret {
		return AuthenticatedClient{}, invalidAssertion("basic authentication and client_secret are not permitted")
	}
	if in.AssertionType != ClientAssertionTypeJWTBearer || in.Assertion == "" {
		return AuthenticatedClient{}, invalidAssertion("client_assertion_type jwt-bearer and client_assertion are required")
	}
	if len(in.Assertion) > MaxClientAssertionBytes || strings.Count(in.Assertion, ".") != 2 {
		return AuthenticatedClient{}, invalidAssertion("malformed client_assertion")
	}

	parts := strings.Split(in.Assertion, ".")
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return AuthenticatedClient{}, invalidAssertion("malformed assertion header encoding")
	}
	var hdrMap map[string]json.RawMessage
	if err := secjson.DecodeSingleObjectNoDupes(hdrBytes, &hdrMap); err != nil {
		return AuthenticatedClient{}, invalidAssertion("malformed assertion header JSON")
	}
	for _, forbidden := range disallowedAssertionHeaders {
		if _, present := hdrMap[forbidden]; present {
			return AuthenticatedClient{}, invalidAssertion("disallowed assertion header " + forbidden)
		}
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || !secjson.ExactMemberNames(hdrMap, "alg", "typ", "kid") {
		return AuthenticatedClient{}, invalidAssertion("invalid assertion header fields")
	}
	if hdr.Alg != string(jose.ES256) {
		return AuthenticatedClient{}, invalidAssertion("unsupported assertion alg")
	}
	if hdr.Typ != ClientAssertionJWTType {
		return AuthenticatedClient{}, invalidAssertion("invalid assertion typ")
	}
	if err := cliententity.ValidateKID(hdr.KID); err != nil {
		return AuthenticatedClient{}, invalidAssertion("missing or invalid assertion kid")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AuthenticatedClient{}, invalidAssertion("malformed assertion payload encoding")
	}
	var rawClaims map[string]json.RawMessage
	if err := secjson.DecodeSingleObjectNoDupes(payloadBytes, &rawClaims); err != nil {
		return AuthenticatedClient{}, invalidAssertion("malformed assertion claims JSON")
	}
	var claims struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Iat json.RawMessage `json:"iat"`
		Exp json.RawMessage `json:"exp"`
		Nbf json.RawMessage `json:"nbf"`
		JTI string          `json:"jti"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil || !secjson.ExactMemberNames(rawClaims, "iss", "sub", "aud", "iat", "exp", "nbf", "jti") {
		return AuthenticatedClient{}, invalidAssertion("invalid assertion claims")
	}
	if claims.Iss == "" || claims.Sub == "" || claims.Iss != claims.Sub {
		return AuthenticatedClient{}, invalidAssertion("assertion iss and sub must be present and equal")
	}
	if in.FormClientID != "" && in.FormClientID != claims.Iss {
		return AuthenticatedClient{}, invalidAssertion("client_id parameter does not match assertion")
	}

	jws, err := jose.ParseSignedCompact(in.Assertion, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return AuthenticatedClient{}, invalidAssertion("invalid JWS signature structure")
	}

	aud, err := parseExclusiveAudience(claims.Aud)
	if err != nil || aud != in.Issuer {
		return AuthenticatedClient{}, invalidAssertion("assertion aud must match realm issuer exclusively")
	}

	iat, err := parseJWTNumericTime(claims.Iat)
	if err != nil {
		return AuthenticatedClient{}, invalidAssertion("invalid assertion iat")
	}
	exp, err := parseJWTNumericTime(claims.Exp)
	if err != nil {
		return AuthenticatedClient{}, invalidAssertion("invalid assertion exp")
	}
	if !exp.After(iat) || exp.Sub(iat) > MaxClientAssertionLifetime {
		return AuthenticatedClient{}, invalidAssertion("assertion lifetime out of bounds")
	}
	now := v.now()
	if iat.After(now.Add(ClientAssertionClockSkew)) {
		return AuthenticatedClient{}, invalidAssertion("assertion iat is in the future")
	}
	if now.After(exp.Add(ClientAssertionClockSkew)) {
		return AuthenticatedClient{}, invalidAssertion("assertion expired")
	}
	if len(claims.Nbf) > 0 {
		nbf, err := parseJWTNumericTime(claims.Nbf)
		if err != nil {
			return AuthenticatedClient{}, invalidAssertion("invalid assertion nbf")
		}
		if nbf.After(now.Add(ClientAssertionClockSkew)) || nbf.After(exp) {
			return AuthenticatedClient{}, invalidAssertion("assertion not yet valid")
		}
	}
	if claims.JTI == "" || len(claims.JTI) > MaxAssertionJTILength {
		return AuthenticatedClient{}, invalidAssertion("invalid assertion jti")
	}

	clientRefID, thumbprint, err := v.keys.AcceptWithActiveKey(ctx, in.RealmID, claims.Iss, cliententity.KeyPurposeClientAuth, hdr.KID, func(pubKey *ecdsa.PublicKey, clientRefID uuid.UUID) (oidcentity.ReplayItem, error) {
		if _, err := jws.Verify(pubKey); err != nil {
			return oidcentity.ReplayItem{}, invalidAssertion("assertion signature verification failed")
		}
		return oidcentity.ReplayItem{
			Purpose:   oidcentity.ReplayPurposeClientAssertion,
			ScopeKey:  clientRefID.String(),
			TokenID:   claims.JTI,
			ExpiresAt: exp.Add(35 * time.Second),
		}, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, cliententity.ErrClientKeyNotFound):
			return AuthenticatedClient{}, invalidAssertion("unknown or inactive client signing key")
		case errors.Is(err, oidcentity.ErrReplayDetected):
			return AuthenticatedClient{}, invalidAssertion("assertion jti replayed")
		case errors.Is(err, ErrInvalidClientAssertion), errors.Is(err, oidcentity.ErrPersistenceUnavailable):
			return AuthenticatedClient{}, err
		default:
			return AuthenticatedClient{}, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
		}
	}
	return AuthenticatedClient{ClientRefID: clientRefID, ClientID: claims.Iss, KeyID: hdr.KID, KeyThumbprint: thumbprint}, nil
}

func parseExclusiveAudience(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("missing aud")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return "", errors.New("empty aud")
		}
		return s, nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		if len(arr) != 1 || arr[0] == "" {
			return "", errors.New("aud array must contain exactly one non-empty string")
		}
		return arr[0], nil
	}
	return "", errors.New("invalid aud format")
}

func parseJWTNumericTime(raw json.RawMessage) (time.Time, error) {
	if len(raw) == 0 {
		return time.Time{}, errors.New("missing timestamp")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed[0] == '"' || trimmed == "null" || trimmed == "true" || trimmed == "false" {
		return time.Time{}, errors.New("timestamp must be a JSON number")
	}
	val, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 || val > 4102444800 {
		return time.Time{}, errors.New("timestamp out of range")
	}
	sec := int64(math.Floor(val))
	nsec := int64(math.Round((val - float64(sec)) * 1e9))
	return time.Unix(sec, nsec).UTC(), nil
}

func invalidAssertion(reason string) error {
	return errors.Join(ErrInvalidClientAssertion, errors.New(reason))
}
