package httpsec_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

type memKeyLookup struct {
	mu     sync.Mutex
	replay *memReplayStore
	keys   map[string]struct {
		pub         *ecdsa.PublicKey
		clientRefID uuid.UUID
		thumbprint  []byte
		revoked     bool
	}
}

func (m *memKeyLookup) add(realmID uuid.UUID, clientID string, refID uuid.UUID, purpose cliententity.KeyPurpose, kid string, pub *ecdsa.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		m.keys = make(map[string]struct {
			pub         *ecdsa.PublicKey
			clientRefID uuid.UUID
			thumbprint  []byte
			revoked     bool
		})
	}
	m.keys[realmID.String()+"|"+clientID+"|"+string(purpose)+"|"+kid] = struct {
		pub         *ecdsa.PublicKey
		clientRefID uuid.UUID
		thumbprint  []byte
		revoked     bool
	}{pub: pub, clientRefID: refID, thumbprint: make([]byte, 32)}
}

func (m *memKeyLookup) LookupActivePublicKey(_ context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) (*ecdsa.PublicKey, uuid.UUID, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.keys[realmID.String()+"|"+clientID+"|"+string(purpose)+"|"+kid]
	if !ok || entry.revoked {
		return nil, uuid.Nil(), nil, cliententity.ErrClientKeyNotFound
	}
	return entry.pub, entry.clientRefID, entry.thumbprint, nil
}

func (m *memKeyLookup) AcceptWithActiveKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string, verify func(*ecdsa.PublicKey, uuid.UUID) (oidcentity.ReplayItem, error)) (uuid.UUID, []byte, error) {
	pub, ref, thumbprint, err := m.LookupActivePublicKey(ctx, realmID, clientID, purpose, kid)
	if err != nil {
		return uuid.Nil(), nil, err
	}
	item, err := verify(pub, ref)
	if err != nil {
		return uuid.Nil(), nil, err
	}
	if m.replay == nil {
		return uuid.Nil(), nil, oidcentity.ErrPersistenceUnavailable
	}
	if err := m.replay.Consume(ctx, realmID, item); err != nil {
		return uuid.Nil(), nil, err
	}
	return ref, thumbprint, nil
}

func (m *memKeyLookup) HasThumbprintInRealm(context.Context, uuid.UUID, []byte) (bool, error) {
	return false, nil
}

type memReplayStore struct {
	mu   sync.Mutex
	seen map[string]bool
	fail error
}

func (m *memReplayStore) Consume(_ context.Context, realmID uuid.UUID, items ...oidcentity.ReplayItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	if m.seen == nil {
		m.seen = make(map[string]bool)
	}
	for _, it := range items {
		k := realmID.String() + "|" + string(it.Purpose) + "|" + it.ScopeKey + "|" + it.TokenID
		if m.seen[k] {
			return oidcentity.ErrReplayDetected
		}
	}
	for _, it := range items {
		k := realmID.String() + "|" + string(it.Purpose) + "|" + it.ScopeKey + "|" + it.TokenID
		m.seen[k] = true
	}
	return nil
}

func signTestAssertion(t *testing.T, priv *ecdsa.PrivateKey, header map[string]any, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(header)
	clmJSON, _ := json.Marshal(claims)
	return signRawAssertion(t, priv, hdrJSON, clmJSON)
}

func signRawAssertion(t *testing.T, priv *ecdsa.PrivateKey, hdrJSON, clmJSON []byte) string {
	t.Helper()
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Sign using custom header/payload by creating a compact JWS via raw ecdsa for full header control:
	_ = signer
	// Use jose.Signer when standard headers match, or sign with crypto/ecdsa directly for arbitrary headers.
	return signCompactES256Raw(t, priv, signingInput)
}

func signCompactES256Raw(t *testing.T, priv *ecdsa.PrivateKey, signingInput string) string {
	t.Helper()
	// Use go-jose's internal format via crypto/sha256 + ecdsa.Sign -> 64-byte raw r||s.
	h := jose.SignatureAlgorithm(jose.ES256)
	_ = h
	return rawSignES256(t, priv, signingInput)
}

func TestClientAssertionVerifierMatrix(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	realmID := uuid.NewV7()
	clientRefID := uuid.NewV7()
	issuer := "https://sso.example.test/realms/acme"
	now := time.Unix(1797000000, 0).UTC()

	keys := &memKeyLookup{}
	keys.add(realmID, "svc-1", clientRefID, cliententity.KeyPurposeClientAuth, "k1", &priv.PublicKey)
	keys.add(realmID, "svc-1", clientRefID, cliententity.KeyPurposeHTTPSignature, "http-1", &otherPriv.PublicKey)
	replay := &memReplayStore{}
	keys.replay = replay
	v := httpsec.NewClientAssertionVerifier(keys).WithClock(func() time.Time { return now })

	baseHdr := func() map[string]any {
		return map[string]any{"alg": "ES256", "typ": "client-authentication+jwt", "kid": "k1"}
	}
	baseClaims := func(jti string) map[string]any {
		return map[string]any{
			"iss": "svc-1",
			"sub": "svc-1",
			"aud": issuer,
			"iat": now.Unix(),
			"exp": now.Add(60 * time.Second).Unix(),
			"jti": jti,
		}
	}

	// 1. Valid string aud & valid unitary array aud
	for idx, aud := range []any{issuer, []string{issuer}} {
		cl := baseClaims("jti-ok-" + string(rune('0'+idx)))
		cl["aud"] = aud
		raw := signTestAssertion(t, priv, baseHdr(), cl)
		got, err := v.Verify(context.Background(), httpsec.VerifyAssertionInput{
			RealmID:       realmID,
			Issuer:        issuer,
			AssertionType: httpsec.ClientAssertionTypeJWTBearer,
			Assertion:     raw,
		})
		if err != nil || got.ClientID != "svc-1" || got.ClientRefID != clientRefID {
			t.Fatalf("case %d failed: got=%+v err=%v", idx, got, err)
		}
	}

	for _, name := range []string{"iss", "sub", "aud", "iat", "exp", "jti"} {
		claims := baseClaims("case-" + name)
		claims[strings.ToUpper(name)] = claims[name]
		delete(claims, name)
		_, err := v.Verify(context.Background(), httpsec.VerifyAssertionInput{
			RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
			Assertion: signTestAssertion(t, priv, baseHdr(), claims),
		})
		if !errors.Is(err, httpsec.ErrInvalidClientAssertion) {
			t.Fatalf("accepted miscapitalized %s: %v", name, err)
		}
	}
	// 2. Replay of same jti fails
	rawReplay := signTestAssertion(t, priv, baseHdr(), baseClaims("jti-ok-0"))
	if _, err := v.Verify(context.Background(), httpsec.VerifyAssertionInput{
		RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer, Assertion: rawReplay,
	}); !errors.Is(err, httpsec.ErrInvalidClientAssertion) {
		t.Fatalf("expected replay rejection, got %v", err)
	}

	// 3. Comprehensive negative matrix
	negatives := []struct {
		name  string
		input httpsec.VerifyAssertionInput
	}{
		{
			name: "basic_auth_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, baseHdr(), baseClaims("jti-basic")), HasBasicAuth: true,
			},
		},
		{
			name: "missing_typ",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, map[string]any{"alg": "ES256", "kid": "k1"}, baseClaims("jti-notyp")),
			},
		},
		{
			name: "wrong_typ_jwt",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, map[string]any{"alg": "ES256", "typ": "JWT", "kid": "k1"}, baseClaims("jti-jwt")),
			},
		},
		{
			name: "wrong_typ_dpop",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, map[string]any{"alg": "ES256", "typ": "dpop+jwt", "kid": "k1"}, baseClaims("jti-dpop")),
			},
		},
		{
			name: "jku_header_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, map[string]any{"alg": "ES256", "typ": "client-authentication+jwt", "kid": "k1", "jku": "https://evil.test/jwks"}, baseClaims("jti-jku")),
			},
		},
		{
			name: "aud_token_endpoint_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-aud-ep")
					c["aud"] = issuer + "/token"
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "aud_trailing_slash_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-aud-slash")
					c["aud"] = issuer + "/"
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "aud_extra_audience_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-aud-multi")
					c["aud"] = []string{issuer, "https://other.test"}
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "iss_sub_mismatch",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-sub")
					c["sub"] = "other"
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "form_client_id_mismatch",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, FormClientID: "other-client", AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, baseHdr(), baseClaims("jti-fcid")),
			},
		},
		{
			name: "lifetime_exceeds_60s",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-ttl")
					c["exp"] = now.Add(61 * time.Second).Unix()
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "future_nbf_beyond_skew",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-nbf")
					c["nbf"] = now.Add(6 * time.Second).Unix()
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "expired_beyond_skew",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: func() string {
					c := baseClaims("jti-exp")
					c["iat"] = now.Add(-70 * time.Second).Unix()
					c["exp"] = now.Add(-10 * time.Second).Unix()
					return signTestAssertion(t, priv, baseHdr(), c)
				}(),
			},
		},
		{
			name: "wrong_purpose_key_http_signature_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, otherPriv, map[string]any{"alg": "ES256", "typ": "client-authentication+jwt", "kid": "http-1"}, baseClaims("jti-purpose")),
			},
		},
		{
			name: "duplicate_json_key_in_claims_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signRawAssertion(t, priv,
					[]byte(`{"alg":"ES256","typ":"client-authentication+jwt","kid":"k1"}`),
					[]byte(`{"iss":"svc-1","sub":"svc-1","aud":"`+issuer+`","aud":"evil","iat":1797000000,"exp":1797000060,"jti":"jti-dup"}`),
				),
			},
		},
		{
			name: "oversized_jti_rejected",
			input: httpsec.VerifyAssertionInput{
				RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
				Assertion: signTestAssertion(t, priv, baseHdr(), baseClaims(strings.Repeat("a", 257))),
			},
		},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), tc.input); !errors.Is(err, httpsec.ErrInvalidClientAssertion) {
				t.Fatalf("expected ErrInvalidClientAssertion, got %v", err)
			}
		})
	}

	// 4. Persistence outage fails closed with ErrPersistenceUnavailable
	replay.fail = oidcentity.ErrPersistenceUnavailable
	if _, err := v.Verify(context.Background(), httpsec.VerifyAssertionInput{
		RealmID: realmID, Issuer: issuer, AssertionType: httpsec.ClientAssertionTypeJWTBearer,
		Assertion: signTestAssertion(t, priv, baseHdr(), baseClaims("jti-db-down")),
	}); !errors.Is(err, oidcentity.ErrPersistenceUnavailable) {
		t.Fatalf("expected ErrPersistenceUnavailable, got %v", err)
	}
}
