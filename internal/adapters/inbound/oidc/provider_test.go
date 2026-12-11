package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type memoryRealmLookup map[string]oidcentity.RealmInfo

func (m memoryRealmLookup) GetActiveBySlug(_ context.Context, slug string) (oidcentity.RealmInfo, error) {
	info, ok := m[slug]
	if !ok {
		return oidcentity.RealmInfo{}, errors.New("not found")
	}
	return info, nil
}

func generateTestES256Key(t *testing.T, kid string) *fakes.ECDSASigningKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return &fakes.ECDSASigningKey{
		KeyID:   kid,
		Alg:     jose.ES256,
		PrivKey: priv,
	}
}

func TestMultiRealmDiscoveryJWKSAndAuthCodePKCEFlow(t *testing.T) {
	realmAID := uuid.New()
	realmBID := uuid.New()

	repo := fakes.NewMemoryPoCRepository()
	keyA := generateTestES256Key(t, "kid-realm-a")
	keyB := generateTestES256Key(t, "kid-realm-b")
	repo.RegisterRealmKey(realmAID, keyA)
	repo.RegisterRealmKey(realmBID, keyB)

	redirectURI := "https://app.example.com/callback"
	repo.RegisterClient(realmAID, &fakes.MemoryClient{
		ID:            "client-a",
		SecretHash:    fakes.HashClientSecret("super-client-secret"),
		Type:          op.ApplicationTypeWeb,
		Auth:          zoidc.AuthMethodBasic,
		Redirects:     []string{redirectURI},
		AllowedScopes: []string{"openid", "profile", "email"},
		LoginPath:     "/realms/realm-a/login",
	})

	handler, err := NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL: "https://sso.example.com",
		Lookup: memoryRealmLookup{
			"realm-a": {ID: realmAID, Slug: "realm-a"},
			"realm-b": {ID: realmBID, Slug: "realm-b"},
		},
		Repository: repo,
	})
	if err != nil {
		t.Fatalf("NewMultiRealmHandler: %v", err)
	}

	// 1. Verify isolated Discovery documents and untrusted Host header resistance
	for _, slug := range []string{"realm-a", "realm-b"} {
		req := httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/"+slug+"/.well-known/openid-configuration", nil)
		req.Host = "evil.attacker.example"
		req.Header.Set("X-Forwarded-Host", "evil.attacker.example")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("discovery for %s returned %d: %s", slug, rec.Code, rec.Body.String())
		}
		var doc zoidc.DiscoveryConfiguration
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("decode discovery %s: %v", slug, err)
		}
		wantIssuer := "https://sso.example.com/realms/" + slug
		if doc.Issuer != wantIssuer {
			t.Fatalf("issuer mismatch for %s: got %q, want %q", slug, doc.Issuer, wantIssuer)
		}
		if doc.TokenEndpoint != wantIssuer+"/token" || doc.JwksURI != wantIssuer+"/jwks" {
			t.Fatalf("unexpected discovery endpoints for %s: token=%q jwks=%q", slug, doc.TokenEndpoint, doc.JwksURI)
		}
		if !slices.Equal(doc.GrantTypesSupported, []zoidc.GrantType{zoidc.GrantTypeCode, zoidc.GrantTypeRefreshToken, zoidc.GrantTypeClientCredentials}) ||
			!slices.Equal(doc.ResponseTypesSupported, []string{string(zoidc.ResponseTypeCode)}) || doc.DeviceAuthorizationEndpoint != "" {
			t.Fatalf("unexpected Discovery grant and response capabilities: %v %v", doc.GrantTypesSupported, doc.ResponseTypesSupported)
		}
	}

	// 2. Verify isolated JWKS without private material
	fetchJWKS := func(slug string) jose.JSONWebKeySet {
		req := httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/"+slug+"/jwks", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("jwks %s returned %d", slug, rec.Code)
		}
		if strings.Contains(rec.Body.String(), `"d"`) {
			t.Fatalf("JWKS for %s must not contain private parameter d: %s", slug, rec.Body.String())
		}
		var jwks jose.JSONWebKeySet
		if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil {
			t.Fatalf("decode jwks %s: %v", slug, err)
		}
		if len(jwks.Keys) != 1 {
			t.Fatalf("expected 1 key for %s, got %d", slug, len(jwks.Keys))
		}
		return jwks
	}
	jwksA := fetchJWKS("realm-a")
	jwksB := fetchJWKS("realm-b")
	if jwksA.Keys[0].KeyID != "kid-realm-a" || jwksB.Keys[0].KeyID != "kid-realm-b" {
		t.Fatalf("unexpected JWKS key IDs: a=%q b=%q", jwksA.Keys[0].KeyID, jwksB.Keys[0].KeyID)
	}

	// 3. Reject missing PKCE
	noPKCEURL := "https://sso.example.com/realms/realm-a/authorize?" + url.Values{
		"client_id":     {"client-a"},
		"redirect_uri":  {redirectURI},
		"response_type": {"code"},
		"scope":         {"openid"},
		"state":         {"st-1"},
		"nonce":         {"nc-1"},
	}.Encode()
	recNoPKCE := httptest.NewRecorder()
	handler.ServeHTTP(recNoPKCE, httptest.NewRequest(http.MethodGet, noPKCEURL, nil))
	if recNoPKCE.Code == http.StatusFound {
		loc, _ := url.Parse(recNoPKCE.Header().Get("Location"))
		if loc.Query().Get("error") == "" {
			t.Fatalf("expected error redirect when PKCE is omitted, got location %s", loc.String())
		}
	}

	// 4. Full Authorization Code + PKCE S256 flow on realm-a
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier-length-ok"
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	authURL := "https://sso.example.com/realms/realm-a/authorize?" + url.Values{
		"client_id":             {"client-a"},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile"},
		"state":                 {"state-xyz"},
		"nonce":                 {"nonce-abc"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	recAuth := httptest.NewRecorder()
	handler.ServeHTTP(recAuth, httptest.NewRequest(http.MethodGet, authURL, nil))
	if recAuth.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect to login, got %d: %s", recAuth.Code, recAuth.Body.String())
	}
	loginRedirect, err := url.Parse(recAuth.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse login redirect: %v", err)
	}
	authReqID := loginRedirect.Query().Get("authRequestID")
	if authReqID == "" {
		t.Fatalf("missing authRequestID in login redirect: %s", loginRedirect.String())
	}

	// Simulate user login completion
	subjectID := uuid.NewString()
	if err := repo.CompleteAuthRequest(realmAID, authReqID, subjectID); err != nil {
		t.Fatalf("CompleteAuthRequest: %v", err)
	}

	cbURL := "https://sso.example.com/realms/realm-a/authorize/callback?id=" + url.QueryEscape(authReqID)
	recCB := httptest.NewRecorder()
	handler.ServeHTTP(recCB, httptest.NewRequest(http.MethodGet, cbURL, nil))
	if recCB.Code != http.StatusFound {
		t.Fatalf("expected 302 callback redirect to RP, got %d: %s", recCB.Code, recCB.Body.String())
	}
	rpRedirect, err := url.Parse(recCB.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse RP redirect: %v", err)
	}
	code := rpRedirect.Query().Get("code")
	if code == "" || rpRedirect.Query().Get("state") != "state-xyz" {
		t.Fatalf("unexpected RP callback query: %s", rpRedirect.RawQuery)
	}

	// 5. Test valid exchange, replay rejection, and wrong code_verifier on a fresh code.
	tokenReq := func(authCode, codeVerifier string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"redirect_uri":  {redirectURI},
			"code_verifier": {codeVerifier},
		}
		req := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/realm-a/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-a", "super-client-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	recToken := tokenReq(code, verifier)
	if recToken.Code != http.StatusOK {
		t.Fatalf("expected 200 on token exchange, got %d: %s", recToken.Code, recToken.Body.String())
	}
	var tokenResp zoidc.AccessTokenResponse
	if err := json.Unmarshal(recToken.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokenResp.IDToken == "" || tokenResp.AccessToken == "" {
		t.Fatal("expected both id_token and access_token")
	}

	// Verify ID token signature using realm-a JWKS
	sig, err := jose.ParseSigned(tokenResp.IDToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse id_token JWS: %v", err)
	}
	payload, err := sig.Verify(jwksA.Keys[0])
	if err != nil {
		t.Fatalf("verify id_token against realm-a JWKS: %v", err)
	}
	var claims zoidc.IDTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal id_token claims: %v", err)
	}
	if claims.Issuer != "https://sso.example.com/realms/realm-a" {
		t.Fatalf("unexpected id_token iss: %q", claims.Issuer)
	}
	if claims.Subject != subjectID {
		t.Fatalf("unexpected id_token sub: %q", claims.Subject)
	}

	// Verify realm-b JWKS rejects realm-a's ID token
	if _, err := sig.Verify(jwksB.Keys[0]); err == nil {
		t.Fatal("expected realm-b JWKS to reject realm-a ID token")
	}

	// 6. Verify authorization_code cannot be replayed
	recReplay := tokenReq(code, verifier)
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on authorization_code replay, got %d: %s", recReplay.Code, recReplay.Body.String())
	}

	// 7. Verify wrong code_verifier is rejected
	recAuth2 := httptest.NewRecorder()
	handler.ServeHTTP(recAuth2, httptest.NewRequest(http.MethodGet, authURL, nil))
	loginRedirect2, _ := url.Parse(recAuth2.Header().Get("Location"))
	authReqID2 := loginRedirect2.Query().Get("authRequestID")
	_ = repo.CompleteAuthRequest(realmAID, authReqID2, subjectID)
	recCB2 := httptest.NewRecorder()
	handler.ServeHTTP(recCB2, httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/realm-a/authorize/callback?id="+url.QueryEscape(authReqID2), nil))
	rpRedirect2, _ := url.Parse(recCB2.Header().Get("Location"))
	code2 := rpRedirect2.Query().Get("code")

	recWrongPKCE := tokenReq(code2, "wrong-verifier-with-enough-length-for-validation-check")
	if recWrongPKCE.Code == http.StatusOK {
		t.Fatal("expected wrong code_verifier to be rejected")
	}
}

func TestCORSAllowsOnlyRegisteredOriginsWithoutCredentials(t *testing.T) {
	realmID := uuid.New()
	repo := fakes.NewMemoryPoCRepository()
	repo.RegisterRealmKey(realmID, generateTestES256Key(t, "kid-cors"))
	repo.RegisterAllowedOrigin(realmID, "https://spa.example.com")
	handler, err := NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL: "https://sso.example.com",
		Lookup:        memoryRealmLookup{"realm-a": {ID: realmID, Slug: "realm-a"}},
		Repository:    repo,
	})
	if err != nil {
		t.Fatal(err)
	}
	preflight := func(path, origin string) http.Header {
		req := httptest.NewRequest(http.MethodOptions, "https://sso.example.com/realms/realm-a"+path, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", http.MethodPost)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Header()
	}

	if h := preflight("/token", "https://spa.example.com"); h.Get("Access-Control-Allow-Origin") != "https://spa.example.com" {
		t.Fatalf("a registered origin must be allowed on /token, headers=%v", h)
	} else if h.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("CORS must not allow credentials: tokens travel in headers and bodies, never cookies")
	}
	for _, path := range []string{"/token", "/userinfo", "/introspect", "/revoke"} {
		if h := preflight(path, "https://evil.example.net"); h.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("an unregistered origin must not be allowed on %s, headers=%v", path, h)
		}
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks"} {
		if h := preflight(path, "https://evil.example.net"); h.Get("Access-Control-Allow-Origin") == "" {
			t.Fatalf("public metadata %s must stay readable from any origin", path)
		}
	}
}

// denyingLimiter refuses every attempt and records the client IPs it saw.
type denyingLimiter struct{ ips []string }

func (d *denyingLimiter) AllowAttempt(_ uuid.UUID, clientIP, _ string) bool {
	d.ips = append(d.ips, clientIP)
	return false
}

func TestTokenAndIntrospectionEndpointsAreRateLimited(t *testing.T) {
	realmID := uuid.New()
	repo := fakes.NewMemoryPoCRepository()
	repo.RegisterRealmKey(realmID, generateTestES256Key(t, "kid-limited"))
	limiter := &denyingLimiter{}
	handler, err := NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL:   "https://sso.example.com",
		Lookup:          memoryRealmLookup{"limited": {ID: realmID, Slug: "limited"}},
		Repository:      repo,
		EndpointLimiter: limiter,
	})
	if err != nil {
		t.Fatalf("NewMultiRealmHandler: %v", err)
	}
	for _, path := range []string{"/token", "/introspect"} {
		req := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/limited"+path, strings.NewReader("grant_type=authorization_code"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s: expected 429 with Retry-After, got %d %s", path, rec.Code, rec.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/limited/.well-known/openid-configuration", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(limiter.ips) != 2 {
		t.Fatalf("discovery must not be throttled: %d, limiter saw %d requests", rec.Code, len(limiter.ips))
	}
}
