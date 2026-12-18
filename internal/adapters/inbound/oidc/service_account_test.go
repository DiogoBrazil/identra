package oidc

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/crypto"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

const (
	saBaseURL = "https://sso.example.com"
	saIssuerA = saBaseURL + "/realms/realm-a"
	saIssuerB = saBaseURL + "/realms/realm-b"
)

type serviceAccountHarness struct {
	handler   *MultiRealmHandler
	repo      *fakes.MemoryPoCRepository
	secStore  *fakes.MemorySecurityStore
	svcPriv   *ecdsa.PrivateKey
	webPriv   *ecdsa.PrivateKey
	realmBKey *ecdsa.PrivateKey
	dpopPriv  *ecdsa.PrivateKey
	realmA    uuid.UUID
	realmB    uuid.UUID
	keyA      *fakes.ECDSASigningKey
	verifier  *ServiceAccountVerifier
}

func newServiceAccountHarness(t *testing.T) *serviceAccountHarness {
	t.Helper()
	h := &serviceAccountHarness{
		repo:     fakes.NewMemoryPoCRepository(),
		secStore: fakes.NewMemorySecurityStore(),
		realmA:   uuid.NewV7(),
		realmB:   uuid.NewV7(),
	}
	var err error
	h.svcPriv, err = fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	h.webPriv, err = fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	h.realmBKey, err = fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	h.dpopPriv, err = fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	h.keyA = generateTestES256Key(t, "kid-a")
	h.repo.RegisterRealmKey(h.realmA, h.keyA)
	h.repo.RegisterRealmKey(h.realmB, generateTestES256Key(t, "kid-b"))
	for _, c := range []*fakes.MemoryClient{
		{ID: "svc", Permissions: []string{"identra:users:read", "identra:users:write"}},
		{ID: "web-app", Redirects: []string{"https://app.example.com/cb"}},
		{ID: "spa", Type: op.ApplicationTypeUserAgent, Auth: zoidc.AuthMethodNone, Redirects: []string{"https://app.example.com/cb"}},
	} {
		if c.Auth == "" {
			c.Type, c.Auth = op.ApplicationTypeWeb, zoidc.AuthMethodPrivateKeyJWT
		}
		c.AllowedScopes = []string{"openid"}
		h.repo.RegisterClient(h.realmA, c)
	}
	h.secStore.RegisterKey(h.realmA, "svc", uuid.NewV7(), cliententity.KeyPurposeClientAuth, "svc-k1", &h.svcPriv.PublicKey)
	h.secStore.RegisterKey(h.realmA, "web-app", uuid.NewV7(), cliententity.KeyPurposeClientAuth, "web-k1", &h.webPriv.PublicKey)

	h.repo.RegisterClient(h.realmB, &fakes.MemoryClient{
		ID: "svc", Type: op.ApplicationTypeWeb, Auth: zoidc.AuthMethodPrivateKeyJWT,
		Permissions: []string{"identra:users:read"},
	})
	h.secStore.RegisterKey(h.realmB, "svc", uuid.NewV7(), cliententity.KeyPurposeClientAuth, "svc-b-k1", &h.realmBKey.PublicKey)

	h.handler, err = NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL: saBaseURL,
		Lookup: memoryRealmLookup{
			"realm-a": {ID: h.realmA, Slug: "realm-a"},
			"realm-b": {ID: h.realmB, Slug: "realm-b"},
		},
		Repository: h.repo,
		Tx:         &fakes.TxManager{},
		ClientKeys: h.secStore,
		Replay:     h.secStore,
		DPoPNonces: h.secStore,
	})
	if err != nil {
		t.Fatalf("NewMultiRealmHandler: %v", err)
	}
	h.verifier = NewServiceAccountVerifier(h.repo)
	return h
}

func (h *serviceAccountHarness) tokenWithAssertion(t *testing.T, realm string, form url.Values, priv *ecdsa.PrivateKey, kid, clientID, issuer string) *httptest.ResponseRecorder {
	t.Helper()
	tokenURL := saBaseURL + "/realms/" + realm + "/token"
	send := func(nonce string) *httptest.ResponseRecorder {
		f := url.Values{}
		for k, v := range form {
			f[k] = slices.Clone(v)
		}
		f.Set("grant_type", string(zoidc.GrantTypeClientCredentials))
		if priv != nil {
			assertion, err := fakes.SignClientAssertion(priv, kid, clientID, issuer, uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			f.Set("client_assertion_type", httpsec.ClientAssertionTypeJWTBearer)
			f.Set("client_assertion", assertion)
		}
		req := httptest.NewRequest(http.MethodPost, tokenURL, strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if h.dpopPriv != nil {
			proof, err := fakes.SignDPoPProof(h.dpopPriv, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		h.handler.ServeHTTP(rec, req)
		return rec
	}
	rec := send("")
	if rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
		rec = send(rec.Header().Get("DPoP-Nonce"))
	}
	return rec
}

func (h *serviceAccountHarness) token(t *testing.T, realm string, form url.Values, clientID string) *httptest.ResponseRecorder {
	t.Helper()
	switch clientID {
	case "svc":
		if realm == "realm-b" {
			return h.tokenWithAssertion(t, realm, form, h.realmBKey, "svc-b-k1", "svc", saIssuerB)
		}
		return h.tokenWithAssertion(t, realm, form, h.svcPriv, "svc-k1", "svc", saIssuerA)
	case "web-app":
		return h.tokenWithAssertion(t, realm, form, h.webPriv, "web-k1", "web-app", saIssuerA)
	default:
		return h.tokenWithAssertion(t, realm, form, nil, "", clientID, "")
	}
}

func realmCtx(id uuid.UUID, slug string) context.Context {
	return oidcentity.WithRealmContext(context.Background(), oidcentity.RealmContext{ID: id, Slug: slug, Issuer: saBaseURL + "/realms/" + slug})
}

func decodeTokenResponse(t *testing.T, rec *httptest.ResponseRecorder) zoidc.AccessTokenResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("token endpoint returned %d: %s", rec.Code, rec.Body.String())
	}
	var resp zoidc.AccessTokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	return resp
}

func TestClientCredentialsIssuesManagementToken(t *testing.T) {
	h := newServiceAccountHarness(t)
	resp := decodeTokenResponse(t, h.token(t, "realm-a", nil, "svc"))
	if resp.RefreshToken != "" || resp.IDToken != "" || resp.TokenType != "DPoP" || resp.ExpiresIn == 0 {
		t.Fatalf("unexpected token response: %+v", resp)
	}

	jws, err := jose.ParseSignedCompact(resp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if typ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType]; typ != accessTokenJWTType {
		t.Fatalf("typ = %v, want %s", typ, accessTokenJWTType)
	}
	var claims map[string]any
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "svc" || claims["client_id"] != "svc" || claims["iss"] != saIssuerA {
		t.Fatalf("unexpected subject/client/issuer claims: %v", claims)
	}
	if aud, _ := claims["aud"].([]any); len(aud) != 1 || aud[0] != saIssuerA+"/api/v1" {
		t.Fatalf("aud = %v, want only the management API", claims["aud"])
	}
	if claims["scope"] != "identra:users:read identra:users:write" {
		t.Fatalf("scope = %v", claims["scope"])
	}
	if _, ok := claims["auth_time"]; ok {
		t.Fatalf("a service account token has no sign-in, so no auth_time: %v", claims)
	}

	tok, err := h.verifier.Verify(realmCtx(h.realmA, "realm-a"), resp.AccessToken)
	if err != nil {
		t.Fatalf("verify issued token: %v", err)
	}
	if tok.ClientID != "svc" || !slices.Equal(tok.Scopes, []string{"identra:users:read", "identra:users:write"}) {
		t.Fatalf("verified token = %+v", tok)
	}
	// The same token is worthless for another realm's management API.
	if _, err := h.verifier.Verify(realmCtx(h.realmB, "realm-b"), resp.AccessToken); !errors.Is(err, ErrInvalidServiceAccountToken) {
		t.Fatalf("token of realm-a accepted by realm-b: %v", err)
	}
}

func TestClientCredentialsScopeSelection(t *testing.T) {
	h := newServiceAccountHarness(t)
	resp := decodeTokenResponse(t, h.token(t, "realm-a", url.Values{"scope": {"identra:users:read"}}, "svc"))
	tok, err := h.verifier.Verify(realmCtx(h.realmA, "realm-a"), resp.AccessToken)
	if err != nil || !slices.Equal(tok.Scopes, []string{"identra:users:read"}) {
		t.Fatalf("requested subset: scopes=%v err=%v", tok.Scopes, err)
	}

	rec := h.token(t, "realm-a", url.Values{"scope": {"identra:clients:write"}}, "svc")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
		t.Fatalf("ungranted scope: %d %s", rec.Code, rec.Body.String())
	}
}

func TestClientCredentialsRejections(t *testing.T) {
	h := newServiceAccountHarness(t)
	unregisteredPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unregistered key", func(t *testing.T) {
		rec := h.tokenWithAssertion(t, "realm-a", nil, unregisteredPriv, "svc-k1", "svc", saIssuerA)
		if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("got %d %s, want invalid_client", rec.Code, rec.Body.String())
		}
	})
	t.Run("unknown client", func(t *testing.T) {
		rec := h.tokenWithAssertion(t, "realm-a", nil, h.svcPriv, "svc-k1", "ghost", saIssuerA)
		if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("got %d %s, want invalid_client", rec.Code, rec.Body.String())
		}
	})
	t.Run("basic auth rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, saIssuerA+"/token", strings.NewReader("grant_type=client_credentials"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("svc", "legacy-secret")
		rec := httptest.NewRecorder()
		h.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("got %d %s, want invalid_client", rec.Code, rec.Body.String())
		}
	})
	t.Run("client_secret in body rejected", func(t *testing.T) {
		rec := h.tokenWithAssertion(t, "realm-a", url.Values{"client_secret": {"legacy"}}, h.svcPriv, "svc-k1", "svc", saIssuerA)
		if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("got %d %s, want invalid_client", rec.Code, rec.Body.String())
		}
	})
	t.Run("public client rejected", func(t *testing.T) {
		rec := h.tokenWithAssertion(t, "realm-a", url.Values{"client_id": {"spa"}}, nil, "", "spa", saIssuerA)
		if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("got %d %s, want invalid_client", rec.Code, rec.Body.String())
		}
	})
	t.Run("client without service account", func(t *testing.T) {
		rec := h.token(t, "realm-a", nil, "web-app")
		if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "unauthorized_client") {
			t.Fatalf("got %d %s, want unauthorized_client", rec.Code, rec.Body.String())
		}
	})
	t.Run("cross-endpoint jti replay rejected", func(t *testing.T) {
		jti := uuid.NewV7().String()
		assertion, err := fakes.SignClientAssertion(h.svcPriv, "svc-k1", "svc", saIssuerA, jti, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		form1 := url.Values{
			"grant_type":            {"client_credentials"},
			"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
			"client_assertion":      {assertion},
		}
		req1 := httptest.NewRequest(http.MethodPost, saIssuerA+"/token", strings.NewReader(form1.Encode()))
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec1 := httptest.NewRecorder()
		h.handler.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusBadRequest {
			// Still consumed client_assertion jti before rejecting missing DPoP proof!
			t.Fatalf("first token attempt unexpected code: %d %s", rec1.Code, rec1.Body.String())
		}

		// Reusing the same assertion jti on /introspect must fail authentication.
		form2 := url.Values{
			"token":                 {"dummy-token"},
			"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
			"client_assertion":      {assertion},
		}
		req2 := httptest.NewRequest(http.MethodPost, saIssuerA+"/introspect", strings.NewReader(form2.Encode()))
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec2 := httptest.NewRecorder()
		h.handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusUnauthorized || !strings.Contains(rec2.Body.String(), "invalid_client") {
			t.Fatalf("cross-endpoint replay got %d %s, want 401 invalid_client", rec2.Code, rec2.Body.String())
		}
	})
}

// signTestJWT signs claims with key, with the given JWS typ.
func signTestJWT(t *testing.T, key *fakes.ECDSASigningKey, typ string, claims any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: &jose.JSONWebKey{Key: key.PrivKey, KeyID: key.KeyID}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := crypto.Sign(claims, signer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestServiceAccountVerifierRejections(t *testing.T) {
	h := newServiceAccountHarness(t)
	ctx := realmCtx(h.realmA, "realm-a")
	now := time.Now()
	valid := func() map[string]any {
		return map[string]any{
			"iss": saIssuerA, "sub": "svc", "client_id": "svc", "aud": []string{saIssuerA + "/api/v1"},
			"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(), "jti": uuid.NewV7().String(),
			"scope": "identra:users:read",
			"cnf":   map[string]string{"jkt": fakes.DPoPJKT(&h.dpopPriv.PublicKey)},
		}
	}
	with := func(k string, v any) map[string]any { c := valid(); c[k] = v; return c }
	without := func(k string) map[string]any { c := valid(); delete(c, k); return c }
	otherKey := generateTestES256Key(t, "kid-a") // same kid, different key: forged signature

	if _, err := h.verifier.Verify(ctx, signTestJWT(t, h.keyA, accessTokenJWTType, valid())); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	cases := map[string]string{
		"user token (sub is not the client)": signTestJWT(t, h.keyA, accessTokenJWTType, with("sub", uuid.NewV7().String())),
		"resource server audience":           signTestJWT(t, h.keyA, accessTokenJWTType, with("aud", []string{"orders-api"})),
		"other issuer":                       signTestJWT(t, h.keyA, accessTokenJWTType, with("iss", saIssuerB)),
		"expired":                            signTestJWT(t, h.keyA, accessTokenJWTType, with("exp", now.Add(-time.Minute).Unix())),
		"not yet valid":                      signTestJWT(t, h.keyA, accessTokenJWTType, with("nbf", now.Add(time.Hour).Unix())),
		"missing cnf.jkt":                    signTestJWT(t, h.keyA, accessTokenJWTType, without("cnf")),
		"ID token type":                      signTestJWT(t, h.keyA, "JWT", valid()),
		"forged signature":                   signTestJWT(t, otherKey, accessTokenJWTType, valid()),
		"malformed":                          "not.a.jwt",
		"empty":                              "",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := h.verifier.Verify(ctx, raw); !errors.Is(err, ErrInvalidServiceAccountToken) {
				t.Fatalf("accepted or wrong error: %v", err)
			}
		})
	}
}

func TestManagementPathsReachManagementHandler(t *testing.T) {
	repo := fakes.NewMemoryPoCRepository()
	realmID := uuid.NewV7()
	repo.RegisterRealmKey(realmID, generateTestES256Key(t, "kid"))
	var gotPath string
	var gotRealm oidcentity.RealmContext
	secStore := fakes.NewMemorySecurityStore()
	handler, err := NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL: saBaseURL,
		Lookup:        memoryRealmLookup{"realm-a": {ID: realmID, Slug: "realm-a"}},
		Repository:    repo,
		Tx:            &fakes.TxManager{},
		ClientKeys:    secStore,
		Replay:        secStore,
		DPoPNonces:    secStore,
		Management: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotRealm, _ = oidcentity.RealmFromContext(r.Context())
			w.WriteHeader(http.StatusTeapot)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, saBaseURL+"/realms/realm-a/api/v1/users", nil))
	if rec.Code != http.StatusTeapot || gotPath != "/api/v1/users" || gotRealm.ID != realmID || gotRealm.Issuer != saIssuerA {
		t.Fatalf("management routing: code=%d path=%q realm=%+v", rec.Code, gotPath, gotRealm)
	}
	// Other paths still reach the OIDC provider.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, saBaseURL+"/realms/realm-a/api/v10", nil))
	if rec.Code == http.StatusTeapot {
		t.Fatal("/api/v10 must not reach the management API")
	}
}
