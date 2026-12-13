package httpsec

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/shared/secjson"
)

const (
	DPoPJWTType       = "dpop+jwt"
	MaxDPoPProofBytes = 8 << 10
	MaxDPoPLifetime   = 60 * time.Second
	DPoPClockSkew     = 5 * time.Second
	MaxDPoPJTILength  = 256
	ASDPoPNonceTTL    = 60 * time.Second
	DPoPReplayPadding = 30 * time.Second
)

var (
	// ErrInvalidDPoPProof indicates a syntactically, cryptographically, or semantically invalid DPoP proof.
	ErrInvalidDPoPProof = errors.New("invalid dpop proof")
	// ErrDPoPJKTMismatch indicates a valid DPoP proof signed by a different key than bound to the grant/token.
	ErrDPoPJKTMismatch = errors.New("dpop key thumbprint mismatch")
)

// ErrUseDPoPNonce indicates the authorization server requires a fresh server-issued DPoP nonce.
type ErrUseDPoPNonce struct {
	Nonce string
}

func (e *ErrUseDPoPNonce) Error() string { return "use_dpop_nonce" }

// ValidateDPoPJKT checks that jkt is a 43-character base64url (unpadded) SHA-256 thumbprint.
func ValidateDPoPJKT(jkt string) error {
	if len(jkt) != 43 {
		return errors.New("invalid dpop_jkt length")
	}
	raw, err := base64.RawURLEncoding.DecodeString(jkt)
	if err != nil || len(raw) != sha256.Size {
		return errors.New("invalid dpop_jkt encoding")
	}
	return nil
}

// ComputeATH computes the RFC 9449 access token hash (base64url(sha256(ASCII bytes))).
func ComputeATH(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ParseDPoPAuthorizationHeader requires a single "Authorization: DPoP <token>" header and rejects Bearer or multiple headers.
func ParseDPoPAuthorizationHeader(r *http.Request) (string, error) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", errors.New("single Authorization header is required")
	}
	scheme, tok, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") {
		return "", errors.New("Authorization header must use DPoP scheme")
	}
	tok = strings.TrimSpace(tok)
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", errors.New("empty or malformed DPoP access token")
	}
	return tok, nil
}

// DPoPVerifyInput specifies the verification policy for one HTTP request's DPoP proof.
type DPoPVerifyInput struct {
	RealmID              uuid.UUID
	Request              *http.Request
	Target               oidcentity.RequestTarget
	Purpose              oidcentity.ReplayPurpose
	AccessToken          string
	ExpectedJKT          string
	RequireATH           bool
	RequireNonce         bool
	RejectRegisteredKeys bool
}

// DPoPResult summarizes a verified DPoP proof.
type DPoPResult struct {
	JKT        string
	Thumbprint []byte
	PublicKey  *ecdsa.PublicKey
	JTI        string
	IssuedAt   time.Time
}

// DPoPVerifier validates RFC 9449 DPoP proofs using ES256, canonical URIs, AS nonce challenges, and atomic replay storage.
type DPoPVerifier struct {
	keys   ClientKeyLookup
	replay outbound.ReplayStore
	nonces outbound.DPoPNonceStore
	now    func() time.Time
}

// NewDPoPVerifier constructs a DPoPVerifier.
func NewDPoPVerifier(keys ClientKeyLookup, replay outbound.ReplayStore, nonces outbound.DPoPNonceStore) *DPoPVerifier {
	return &DPoPVerifier{
		keys:   keys,
		replay: replay,
		nonces: nonces,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// WithClock overrides the clock (for deterministic unit tests).
func (v *DPoPVerifier) WithClock(now func() time.Time) *DPoPVerifier {
	v.now = now
	return v
}

var disallowedDPoPHeaders = []string{"jku", "x5u", "x5c", "crit", "b64"}

// VerifyHeaderAndClaims checks header format, embedded P-256 JWK, signature, htm/htu, iat, and ath,
// without touching nonces or replay stores yet (so ExpectedJKT binding checks can happen cleanly too).
func (v *DPoPVerifier) Verify(ctx context.Context, in DPoPVerifyInput) (DPoPResult, error) {
	if err := TargetErrorFromContext(ctx); err != nil {
		return DPoPResult{}, invalidDPoP("request target failed host/proxy validation")
	}
	if in.Request == nil {
		return DPoPResult{}, invalidDPoP("missing request")
	}
	headers := in.Request.Header.Values("DPoP")
	if len(headers) != 1 || headers[0] == "" || len(headers[0]) > MaxDPoPProofBytes {
		return DPoPResult{}, invalidDPoP("single DPoP header within size limits is required")
	}
	rawProof := headers[0]
	if strings.Count(rawProof, ".") != 2 {
		return DPoPResult{}, invalidDPoP("malformed DPoP JWS")
	}

	parts := strings.Split(rawProof, ".")
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DPoPResult{}, invalidDPoP("malformed DPoP header encoding")
	}
	var hdrMap map[string]json.RawMessage
	if err := secjson.DecodeSingleObjectNoDupes(hdrBytes, &hdrMap); err != nil {
		return DPoPResult{}, invalidDPoP("malformed DPoP header JSON")
	}
	for _, forbidden := range disallowedDPoPHeaders {
		if _, present := hdrMap[forbidden]; present {
			return DPoPResult{}, invalidDPoP("disallowed DPoP header " + forbidden)
		}
	}
	var hdr struct {
		Alg string          `json:"alg"`
		Typ string          `json:"typ"`
		JWK json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || !secjson.ExactMemberNames(hdrMap, "alg", "typ", "jwk") {
		return DPoPResult{}, invalidDPoP("invalid DPoP header fields")
	}
	if hdr.Alg != string(jose.ES256) {
		return DPoPResult{}, invalidDPoP("unsupported DPoP alg")
	}
	if hdr.Typ != DPoPJWTType {
		return DPoPResult{}, invalidDPoP("invalid DPoP typ")
	}
	parsedJWK, err := secjson.ParseStrictP256PublicJWK(hdr.JWK)
	if err != nil {
		return DPoPResult{}, invalidDPoP("invalid embedded DPoP jwk")
	}

	jws, err := jose.ParseSignedCompact(rawProof, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return DPoPResult{}, invalidDPoP("invalid DPoP JWS structure")
	}
	if _, err := jws.Verify(parsedJWK.PublicKey); err != nil {
		return DPoPResult{}, invalidDPoP("DPoP signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DPoPResult{}, invalidDPoP("malformed DPoP payload encoding")
	}
	var rawClaims map[string]json.RawMessage
	if err := secjson.DecodeSingleObjectNoDupes(payloadBytes, &rawClaims); err != nil {
		return DPoPResult{}, invalidDPoP("malformed DPoP payload JSON")
	}
	var claims struct {
		JTI   string          `json:"jti"`
		HTM   string          `json:"htm"`
		HTU   string          `json:"htu"`
		IAT   json.RawMessage `json:"iat"`
		ATH   string          `json:"ath"`
		Nonce string          `json:"nonce"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil || !secjson.ExactMemberNames(rawClaims, "jti", "htm", "htu", "iat", "ath", "nonce") {
		return DPoPResult{}, invalidDPoP("invalid DPoP claims")
	}
	if claims.JTI == "" || len(claims.JTI) > MaxDPoPJTILength {
		return DPoPResult{}, invalidDPoP("invalid DPoP jti")
	}
	if claims.HTM == "" || claims.HTM != in.Target.Method {
		return DPoPResult{}, invalidDPoP("DPoP htm mismatch")
	}
	if !matchesCanonicalHTU(claims.HTU, in.Target.PublicHTU()) {
		return DPoPResult{}, invalidDPoP("DPoP htu mismatch")
	}
	iat, err := parseJWTNumericTime(claims.IAT)
	if err != nil {
		return DPoPResult{}, invalidDPoP("invalid DPoP iat")
	}
	now := v.now()
	if iat.After(now.Add(DPoPClockSkew)) {
		return DPoPResult{}, invalidDPoP("DPoP iat in the future")
	}
	if now.Sub(iat) > MaxDPoPLifetime+DPoPClockSkew {
		return DPoPResult{}, invalidDPoP("DPoP proof expired")
	}
	if in.RequireATH {
		if in.AccessToken == "" || claims.ATH == "" {
			return DPoPResult{}, invalidDPoP("DPoP ath is required")
		}
		wantATH := ComputeATH(in.AccessToken)
		if len(claims.ATH) != len(wantATH) || subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(wantATH)) != 1 {
			return DPoPResult{}, invalidDPoP("DPoP ath mismatch")
		}
	}

	if in.RejectRegisteredKeys && v.keys != nil {
		registered, err := v.keys.HasThumbprintInRealm(ctx, in.RealmID, parsedJWK.Thumbprint)
		if err != nil {
			return DPoPResult{}, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
		}
		if registered {
			return DPoPResult{}, invalidDPoP("DPoP key must not reuse registered client credentials key")
		}
	}

	if in.ExpectedJKT != "" {
		if len(parsedJWK.ThumbprintJKT) != len(in.ExpectedJKT) ||
			subtle.ConstantTimeCompare([]byte(parsedJWK.ThumbprintJKT), []byte(in.ExpectedJKT)) != 1 {
			return DPoPResult{}, ErrDPoPJKTMismatch
		}
	}

	if in.RequireNonce {
		if v.nonces == nil {
			return DPoPResult{}, fmt.Errorf("%w: nonce store not configured", oidcentity.ErrPersistenceUnavailable)
		}
		validNonce := false
		if claims.Nonce != "" {
			ok, err := v.nonces.Verify(ctx, in.RealmID, oidcentity.DPoPNonceRoleAS, parsedJWK.ThumbprintJKT, claims.Nonce)
			if err != nil {
				return DPoPResult{}, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
			}
			validNonce = ok
		}
		if !validNonce {
			fresh, err := v.nonces.Issue(ctx, in.RealmID, oidcentity.DPoPNonceRoleAS, parsedJWK.ThumbprintJKT, ASDPoPNonceTTL)
			if err != nil {
				return DPoPResult{}, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
			}
			return DPoPResult{}, &ErrUseDPoPNonce{Nonce: fresh}
		}
	}

	if err := v.replay.Consume(ctx, in.RealmID, oidcentity.ReplayItem{
		Purpose:   in.Purpose,
		ScopeKey:  parsedJWK.ThumbprintJKT,
		TokenID:   claims.JTI,
		ExpiresAt: iat.Add(MaxDPoPLifetime + DPoPClockSkew + DPoPReplayPadding),
	}); err != nil {
		if errors.Is(err, oidcentity.ErrReplayDetected) {
			return DPoPResult{}, invalidDPoP("DPoP jti replayed")
		}
		return DPoPResult{}, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}

	return DPoPResult{
		JKT:        parsedJWK.ThumbprintJKT,
		Thumbprint: parsedJWK.Thumbprint,
		PublicKey:  parsedJWK.PublicKey,
		JTI:        claims.JTI,
		IssuedAt:   iat,
	}, nil
}

func matchesCanonicalHTU(presented, expected string) bool {
	if presented == "" || strings.ContainsAny(presented, "?#") {
		return false
	}
	u, err := url.Parse(presented)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	auth, err := normalizeAuthority(u.Host, strings.ToLower(u.Scheme))
	if err != nil {
		return false
	}
	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	normalized := strings.ToLower(u.Scheme) + "://" + auth + escapedPath
	return normalized == expected
}

func invalidDPoP(reason string) error {
	return errors.Join(ErrInvalidDPoPProof, errors.New(reason))
}
