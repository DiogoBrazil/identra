package fakes

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yaronf/httpsign"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// MemorySecurityStore provides in-memory implementations of ClientKeyLookup, ReplayStore,
// and DPoPNonceStore for unit tests.
type MemorySecurityStore struct {
	mu         sync.Mutex
	keys       map[string]memRegisteredKey
	replays    map[string]time.Time
	nonces     map[string]memDPoPNonce
	operations map[string]memIdempotentOperation
	cond       *sync.Cond
}

type memIdempotentOperation struct {
	digest []byte
	resp   oidcentity.IdempotentResponse
}

type memRegisteredKey struct {
	clientRefID uuid.UUID
	pub         *ecdsa.PublicKey
	thumbprint  []byte
	revoked     bool
}

type memDPoPNonce struct {
	jkt     string
	expires time.Time
}

func NewMemorySecurityStore() *MemorySecurityStore {
	s := &MemorySecurityStore{
		keys:       make(map[string]memRegisteredKey),
		replays:    make(map[string]time.Time),
		nonces:     make(map[string]memDPoPNonce),
		operations: make(map[string]memIdempotentOperation),
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *MemorySecurityStore) RegisterKey(realmID uuid.UUID, clientID string, clientRefID uuid.UUID, purpose cliententity.KeyPurpose, kid string, pub *ecdsa.PublicKey) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		panic(err)
	}
	s.keys[realmID.String()+"|"+clientID+"|"+string(purpose)+"|"+kid] = memRegisteredKey{
		clientRefID: clientRefID,
		pub:         pub,
		thumbprint:  tp,
	}
	return tp
}

func (s *MemorySecurityStore) RevokeKey(realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := realmID.String() + "|" + clientID + "|" + string(purpose) + "|" + kid
	if e, ok := s.keys[k]; ok {
		e.revoked = true
		s.keys[k] = e
	}
}

func (s *MemorySecurityStore) LookupActivePublicKey(_ context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) (*ecdsa.PublicKey, uuid.UUID, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.keys[realmID.String()+"|"+clientID+"|"+string(purpose)+"|"+kid]
	if !ok || e.revoked {
		return nil, uuid.Nil(), nil, cliententity.ErrClientKeyNotFound
	}
	return e.pub, e.clientRefID, e.thumbprint, nil
}

func (s *MemorySecurityStore) AcceptWithActiveKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string, verify func(*ecdsa.PublicKey, uuid.UUID) (oidcentity.ReplayItem, error)) (uuid.UUID, []byte, error) {
	pub, ref, thumbprint, err := s.LookupActivePublicKey(ctx, realmID, clientID, purpose, kid)
	if err != nil {
		return uuid.Nil(), nil, err
	}
	item, err := verify(pub, ref)
	if err != nil {
		return uuid.Nil(), nil, err
	}
	if err := s.Consume(ctx, realmID, item); err != nil {
		return uuid.Nil(), nil, err
	}
	return ref, thumbprint, nil
}

func (s *MemorySecurityStore) HasThumbprintInRealm(_ context.Context, realmID uuid.UUID, thumbprint []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prefix := realmID.String() + "|"
	for k, e := range s.keys {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix && bytes.Equal(e.thumbprint, thumbprint) {
			return true, nil
		}
	}
	return false, nil
}

func (s *MemorySecurityStore) Consume(_ context.Context, realmID uuid.UUID, items ...oidcentity.ReplayItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		k := realmID.String() + "|" + string(it.Purpose) + "|" + it.ScopeKey + "|" + it.TokenID
		if _, exists := s.replays[k]; exists {
			return oidcentity.ErrReplayDetected
		}
	}
	for _, it := range items {
		k := realmID.String() + "|" + string(it.Purpose) + "|" + it.ScopeKey + "|" + it.TokenID
		s.replays[k] = it.ExpiresAt
	}
	return nil
}

func (s *MemorySecurityStore) Issue(_ context.Context, realmID uuid.UUID, role oidcentity.DPoPNonceRole, jkt string, ttl time.Duration) (string, error) {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	raw := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonces[realmID.String()+"|"+string(role)+"|"+raw] = memDPoPNonce{jkt: jkt, expires: time.Now().UTC().Add(ttl)}
	return raw, nil
}

func (s *MemorySecurityStore) Verify(_ context.Context, realmID uuid.UUID, role oidcentity.DPoPNonceRole, jkt, rawNonce string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.nonces[realmID.String()+"|"+string(role)+"|"+rawNonce]
	if !ok {
		return false, nil
	}
	return entry.jkt == jkt && time.Now().UTC().Before(entry.expires), nil
}

var _ outbound.ReplayStore = (*MemorySecurityStore)(nil)
var _ outbound.DPoPNonceStore = (*MemorySecurityStore)(nil)
var _ outbound.IdempotencyStore = (*MemorySecurityStore)(nil)

func idempotencyMapKey(realmID, actorID uuid.UUID, operation, key string) string {
	return realmID.String() + "|" + actorID.String() + "|" + operation + "|" + key
}

func (s *MemorySecurityStore) Claim(ctx context.Context, realmID, actorID uuid.UUID, operation, key string, digest []byte) (*oidcentity.IdempotentResponse, error) {
	mapKey := idempotencyMapKey(realmID, actorID, operation, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, exists := s.operations[mapKey]
		if !exists {
			s.operations[mapKey] = memIdempotentOperation{digest: bytes.Clone(digest)}
			return nil, nil
		}
		if !bytes.Equal(entry.digest, digest) {
			return nil, oidcentity.ErrIdempotencyConflict
		}
		if entry.resp.StatusCode == 0 {
			s.cond.Wait()
			continue
		}
		resp := entry.resp
		resp.Body = bytes.Clone(resp.Body)
		return &resp, nil
	}
}

func (s *MemorySecurityStore) Complete(_ context.Context, realmID, actorID uuid.UUID, operation, key string, resp oidcentity.IdempotentResponse, _ time.Duration) error {
	s.mu.Lock()
	entry, exists := s.operations[idempotencyMapKey(realmID, actorID, operation, key)]
	if !exists {
		s.mu.Unlock()
		return errors.New("idempotency slot missing")
	}
	resp.Body = bytes.Clone(resp.Body)
	entry.resp = resp
	s.operations[idempotencyMapKey(realmID, actorID, operation, key)] = entry
	s.cond.Broadcast()
	s.mu.Unlock()
	return nil
}

// GenerateTestP256Key generates an ECDSA P-256 private key for tests.
func GenerateTestP256Key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// SignClientAssertion creates a valid ES256 client-authentication+jwt assertion for tests.
func SignClientAssertion(priv *ecdsa.PrivateKey, kid, clientID, issuer, jti string, now time.Time) (string, error) {
	if jti == "" {
		jti = uuid.NewV7().String()
	}
	hdrJSON, _ := json.Marshal(map[string]any{
		"alg": "ES256",
		"typ": "client-authentication+jwt",
		"kid": kid,
	})
	clmJSON, _ := json.Marshal(map[string]any{
		"iss": clientID,
		"sub": clientID,
		"aud": issuer,
		"iat": now.UTC().Unix(),
		"exp": now.UTC().Add(60 * time.Second).Unix(),
		"jti": jti,
	})
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign assertion: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// PublicJWKBytes formats an ECDSA P-256 public key as a JWK JSON document.
func PublicJWKBytes(pub *ecdsa.PublicKey, kid string) json.RawMessage {
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	raw, _ := json.Marshal(map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"kid": kid,
		"use": "sig",
		"x":   base64.RawURLEncoding.EncodeToString(xb),
		"y":   base64.RawURLEncoding.EncodeToString(yb),
	})
	return raw
}

// ErrSimulatedFailure is available for fake error tests.
var ErrSimulatedFailure = errors.New("simulated failure")

// DPoPJKT computes the RFC 7638 base64url SHA-256 thumbprint for an EC P-256 public key.
func DPoPJKT(pub *ecdsa.PublicKey) string {
	tp, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(tp)
}

// SignDPoPProof creates an ES256 dpop+jwt proof with an embedded P-256 JWK for tests.
func SignDPoPProof(priv *ecdsa.PrivateKey, method, htu, nonce, ath, jti string, now time.Time) (string, error) {
	if jti == "" {
		jti = uuid.NewV7().String()
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	hdrJSON, _ := json.Marshal(map[string]any{
		"alg": "ES256",
		"typ": "dpop+jwt",
		"jwk": map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(xb),
			"y":   base64.RawURLEncoding.EncodeToString(yb),
		},
	})
	claims := map[string]any{
		"jti": jti,
		"htm": method,
		"htu": htu,
		"iat": now.UTC().Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if ath != "" {
		claims["ath"] = ath
	}
	clmJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign dpop proof: %w", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func init() {
	_ = new(big.Int)
}

// SignManagementRequest builds the external wire image for management handler tests.
func SignManagementRequest(req *http.Request, key *ecdsa.PrivateKey, kid string) error {
	fields := httpsign.NewFields().AddHeaders("@method", "@scheme", "@authority", "@path", "@query", "authorization", "dpop")
	create := req.Method == "POST" && (strings.HasSuffix(req.URL.Path, "/api/v1/clients") || strings.HasSuffix(req.URL.Path, "/api/v1/users"))
	if create {
		if req.Header.Get("Idempotency-Key") == "" {
			req.Header.Set("Idempotency-Key", uuid.NewV7().String())
		}
		fields.AddHeader("idempotency-key")
	}
	if req.Method == "PATCH" || create {
		digest, err := httpsign.GenerateContentDigestHeader(&req.Body, []string{"sha-256"})
		if err != nil {
			return err
		}
		req.Header.Set("Content-Digest", digest)
		fields.AddHeaders("content-type", "content-digest")
	}
	if req.Header.Get("If-Match") != "" {
		fields.AddHeader("if-match")
	}
	config := httpsign.NewSignConfig().SignAlg(true).SetTag("identra-management").SetKeyID(kid).SetNonce(uuid.NewV7().String()).SetExpiresAfter(60).SetSchemeFromRequest(func(*http.Request) string { return req.URL.Scheme })
	signer, err := httpsign.NewP256Signer(*key, config, *fields)
	if err != nil {
		return err
	}
	input, sig, err := httpsign.SignRequest("sig1", *signer, req)
	if err != nil {
		return err
	}
	req.Header.Set("Signature-Input", input)
	req.Header.Set("Signature", sig)
	return nil
}
