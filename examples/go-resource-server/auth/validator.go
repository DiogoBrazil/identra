package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config tells the validator what a valid request to THIS API looks like.
type Config struct {
	Issuer         string   // realm issuer, e.g. https://sso.example.com/realms/acme
	Audience       string   // this API's identifier, listed in "Audiências adicionais" of the app
	AllowedClients []string // client_ids allowed to call this API (empty = any client of the realm)
	PublicOrigin   string   // public scheme://host[:port] of THIS API, as clients call it
	Keys           *JWKS
	Replay         ReplayStore
	Now            func() time.Time
}

// Principal is the authenticated caller, added to the request context by Middleware.
type Principal struct {
	Subject  string         // sub: the Identra user id (or the client_id for service accounts)
	ClientID string         // client_id: the application that obtained the token
	Scopes   []string       // scope, split by spaces
	Claims   map[string]any // every claim of the access token
}

// HasScope reports whether the token carries scope s.
func (p Principal) HasScope(s string) bool { return slices.Contains(p.Scopes, s) }

// AuthError is returned when the request is not authenticated. Status is 401 or 400.
type AuthError struct {
	Status      int
	Code        string // invalid_token, invalid_dpop_proof or invalid_request
	Description string
}

func (e *AuthError) Error() string { return e.Code + ": " + e.Description }

const (
	clockSkew     = 5 * time.Second
	proofLifetime = 60 * time.Second
)

// #region validate
// Validate authenticates one request: the DPoP-bound access token in Authorization and the DPoP
// proof in the DPoP header. Nothing here calls Identra, except to fetch keys after a rotation.
func (c *Config) Validate(r *http.Request) (Principal, error) {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	// 1. Authorization: DPoP <token>. A Bearer presentation is refused even with a valid token.
	authz := r.Header.Values("Authorization")
	if len(authz) != 1 {
		return Principal{}, &AuthError{401, "invalid_token", "a single Authorization header is required"}
	}
	scheme, token, ok := strings.Cut(authz[0], " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") || token == "" {
		return Principal{}, &AuthError{401, "invalid_token", "use Authorization: DPoP <access_token>"}
	}

	// 2. The access token: ES256 signature with a realm key, typ at+jwt.
	header, claims, err := c.verifyJWT(r.Context(), token)
	if err != nil {
		return Principal{}, &AuthError{401, "invalid_token", err.Error()}
	}
	if !strings.EqualFold(header.Typ, "at+jwt") {
		return Principal{}, &AuthError{401, "invalid_token", "not an access token (typ must be at+jwt)"}
	}

	// 3. Its claims: issuer, audience, validity, client and DPoP binding.
	if claims.Iss != c.Issuer {
		return Principal{}, &AuthError{401, "invalid_token", "wrong issuer"}
	}
	if !slices.Contains(claims.Aud, c.Audience) {
		return Principal{}, &AuthError{401, "invalid_token", "token is not meant for this API (aud)"}
	}
	if claims.Exp == 0 || now.After(time.Unix(claims.Exp, 0).Add(clockSkew)) {
		return Principal{}, &AuthError{401, "invalid_token", "token expired"}
	}
	if claims.Nbf != 0 && time.Unix(claims.Nbf, 0).After(now.Add(clockSkew)) {
		return Principal{}, &AuthError{401, "invalid_token", "token not yet valid"}
	}
	if len(c.AllowedClients) > 0 && !slices.Contains(c.AllowedClients, claims.ClientID) {
		return Principal{}, &AuthError{401, "invalid_token", "client not allowed"}
	}
	if claims.Cnf.JKT == "" {
		return Principal{}, &AuthError{401, "invalid_token", "token is not DPoP-bound (cnf.jkt)"}
	}

	// 4. The DPoP proof: signed by the key the token is bound to, for this request, used once.
	if err := c.verifyProof(r, token, claims.Cnf.JKT, now); err != nil {
		return Principal{}, &AuthError{401, "invalid_dpop_proof", err.Error()}
	}
	return Principal{Subject: claims.Sub, ClientID: claims.ClientID, Scopes: strings.Fields(claims.Scope), Claims: claims.raw}, nil
}

// #endregion validate

type jwtHeader struct {
	Alg string          `json:"alg"`
	Typ string          `json:"typ"`
	Kid string          `json:"kid"`
	JWK json.RawMessage `json:"jwk"`
}

type accessClaims struct {
	Iss      string   `json:"iss"`
	Sub      string   `json:"sub"`
	Aud      audience `json:"aud"`
	Exp      int64    `json:"exp"`
	Nbf      int64    `json:"nbf"`
	ClientID string   `json:"client_id"`
	Scope    string   `json:"scope"`
	Cnf      struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
	raw map[string]any
}

// audience accepts "aud" as a string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

func (c *Config) verifyJWT(ctx context.Context, token string) (jwtHeader, accessClaims, error) {
	header, payload, err := parseES256(token, func(h jwtHeader) (*ecdsa.PublicKey, error) {
		if h.Kid == "" {
			return nil, errors.New("missing kid")
		}
		return c.Keys.Key(ctx, h.Kid)
	})
	if err != nil {
		return jwtHeader{}, accessClaims{}, err
	}
	var claims accessClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return jwtHeader{}, accessClaims{}, errors.New("malformed claims")
	}
	_ = json.Unmarshal(payload, &claims.raw)
	return header, claims, nil
}

// parseES256 splits a compact JWS, accepts only alg ES256 and verifies the raw r||s signature with
// the key chosen by keyFor. It returns the header and the payload bytes.
func parseES256(token string, keyFor func(jwtHeader) (*ecdsa.PublicKey, error)) (jwtHeader, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtHeader{}, nil, errors.New("malformed JWT")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, nil, errors.New("malformed header")
	}
	var h jwtHeader
	if err := json.Unmarshal(hb, &h); err != nil || h.Alg != "ES256" {
		return jwtHeader{}, nil, errors.New("only ES256 is accepted")
	}
	pub, err := keyFor(h)
	if err != nil {
		return jwtHeader{}, nil, err
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return jwtHeader{}, nil, errors.New("malformed signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return jwtHeader{}, nil, errors.New("invalid signature")
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, nil, errors.New("malformed payload")
	}
	return h, payload, nil
}

// #region proof
func (c *Config) verifyProof(r *http.Request, token, boundJKT string, now time.Time) error {
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 || len(proofs[0]) > 8<<10 {
		return errors.New("a single DPoP header is required")
	}
	var proofJWK publicJWK
	header, payload, err := parseES256(proofs[0], func(h jwtHeader) (*ecdsa.PublicKey, error) {
		if h.Typ != "dpop+jwt" || h.Kid != "" {
			return nil, errors.New("DPoP proof must have typ dpop+jwt and an embedded jwk")
		}
		if err := json.Unmarshal(h.JWK, &proofJWK); err != nil {
			return nil, errors.New("malformed jwk")
		}
		return parseP256(proofJWK.Kty, proofJWK.Crv, proofJWK.X, proofJWK.Y)
	})
	if err != nil {
		return err
	}
	_ = header
	// The proof key must be the key the token was issued to (RFC 7638 thumbprint).
	if subtle.ConstantTimeCompare([]byte(proofJWK.thumbprint()), []byte(boundJKT)) != 1 {
		return errors.New("proof key does not match the token binding (cnf.jkt)")
	}
	var claims struct {
		JTI string `json:"jti"`
		HTM string `json:"htm"`
		HTU string `json:"htu"`
		IAT int64  `json:"iat"`
		ATH string `json:"ath"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.JTI == "" || len(claims.JTI) > 256 {
		return errors.New("malformed proof claims")
	}
	if claims.HTM != r.Method {
		return errors.New("htm does not match the request method")
	}
	// htu is compared with the PUBLIC URL of this API, built from configuration, never from the
	// Host or X-Forwarded-* headers of the request.
	if claims.HTU != c.PublicOrigin+r.URL.EscapedPath() {
		return errors.New("htu does not match this API's public URL")
	}
	iat := time.Unix(claims.IAT, 0)
	if iat.After(now.Add(clockSkew)) || now.Sub(iat) > proofLifetime+clockSkew {
		return errors.New("proof is too old or from the future (check the clock)")
	}
	ath := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(b64.EncodeToString(ath[:]))) != 1 {
		return errors.New("ath does not match the access token")
	}
	// Each proof is single-use: remember its jti until it can no longer be valid.
	if !c.Replay.FirstUse(boundJKT+":"+claims.JTI, iat.Add(proofLifetime+2*clockSkew)) {
		return errors.New("proof already used")
	}
	return nil
}

// #endregion proof

type publicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (j publicJWK) thumbprint() string {
	sum := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"%s","kty":"%s","x":"%s","y":"%s"}`, j.Crv, j.Kty, j.X, j.Y)))
	return b64.EncodeToString(sum[:])
}

// #region replay
// ReplayStore remembers DPoP proof identifiers. With several replicas of the API it must be shared
// (Redis SETNX with expiry, a database table with a unique key...), or a proof could be replayed
// against another replica.
type ReplayStore interface {
	FirstUse(id string, until time.Time) bool
}

// MemoryReplayStore is a ReplayStore for a single instance.
type MemoryReplayStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (m *MemoryReplayStore) FirstUse(id string, until time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	for k, exp := range m.seen { // small example store: purge expired entries
		if now.After(exp) {
			delete(m.seen, k)
		}
	}
	if _, used := m.seen[id]; used {
		return false
	}
	m.seen[id] = until
	return true
}

// #endregion replay
