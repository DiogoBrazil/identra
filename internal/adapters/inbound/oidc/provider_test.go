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
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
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
	realmAID := uuid.NewV7()
	realmBID := uuid.NewV7()

	repo := fakes.NewMemoryPoCRepository()
	keyA := generateTestES256Key(t, "kid-realm-a")
	keyB := generateTestES256Key(t, "kid-realm-b")
	repo.RegisterRealmKey(realmAID, keyA)
	repo.RegisterRealmKey(realmBID, keyB)

	redirectURI := "https://app.example.com/callback"
	secStore := fakes.NewMemorySecurityStore()
	clientPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key: %v", err)
	}
	const clientKID = "client-a-k1"
	secStore.RegisterKey(realmAID, "client-a", uuid.NewV7(), cliententity.KeyPurposeClientAuth, clientKID, &clientPriv.PublicKey)

	repo.RegisterClient(realmAID, &fakes.MemoryClient{
		ID:            "client-a",
		Type:          op.ApplicationTypeWeb,
		Auth:          zoidc.AuthMethodPrivateKeyJWT,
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
		Tx:         &fakes.TxManager{},
		ClientKeys: secStore,
		Replay:     secStore,
		DPoPNonces: secStore,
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
		if !slices.Equal(doc.TokenEndpointAuthMethodsSupported, []zoidc.AuthMethod{zoidc.AuthMethodNone, zoidc.AuthMethodPrivateKeyJWT}) ||
			!slices.Equal(doc.IntrospectionEndpointAuthMethodsSupported, []zoidc.AuthMethod{zoidc.AuthMethodPrivateKeyJWT}) ||
			!slices.Equal(doc.RevocationEndpointAuthMethodsSupported, []zoidc.AuthMethod{zoidc.AuthMethodNone, zoidc.AuthMethodPrivateKeyJWT}) ||
			!slices.Equal(doc.TokenEndpointAuthSigningAlgValuesSupported, []string{"ES256"}) ||
			!slices.Equal(doc.IntrospectionEndpointAuthSigningAlgValuesSupported, []string{"ES256"}) ||
			!slices.Equal(doc.RevocationEndpointAuthSigningAlgValuesSupported, []string{"ES256"}) {
			t.Fatalf("discovery advertises unsupported client authentication: %+v", doc)
		}
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		dpopAlgs, ok := raw["dpop_signing_alg_values_supported"].([]any)
		if !ok || len(dpopAlgs) != 1 || dpopAlgs[0] != "ES256" {
			t.Fatalf("DPoP discovery = %v", raw["dpop_signing_alg_values_supported"])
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

	// 4. Full Authorization Code + PKCE S256 + DPoP flow on realm-a
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier-length-ok"
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatalf("GenerateTestP256Key dpop: %v", err)
	}
	dpopJKT := fakes.DPoPJKT(&dpopPriv.PublicKey)

	// Reject missing dpop_jkt
	noDPoPJKTURL := "https://sso.example.com/realms/realm-a/authorize?" + url.Values{
		"client_id":             {"client-a"},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile"},
		"state":                 {"state-no-dpop"},
		"nonce":                 {"nonce-no-dpop"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
	recNoJKT := httptest.NewRecorder()
	handler.ServeHTTP(recNoJKT, httptest.NewRequest(http.MethodGet, noDPoPJKTURL, nil))
	if recNoJKT.Code == http.StatusFound {
		if loc, _ := url.Parse(recNoJKT.Header().Get("Location")); loc.Query().Get("error") == "" {
			t.Fatalf("expected error redirect when dpop_jkt omitted, got %s", loc.String())
		}
	}

	authURL := "https://sso.example.com/realms/realm-a/authorize?" + url.Values{
		"client_id":             {"client-a"},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid profile"},
		"state":                 {"state-xyz"},
		"nonce":                 {"nonce-abc"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"dpop_jkt":              {dpopJKT},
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
	subjectID := uuid.NewV7().String()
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

	// 5. Test valid exchange (with AS DPoP-Nonce challenge), Basic auth rejection, replay rejection, and wrong code_verifier on a fresh code.
	tokenReq := func(authCode, codeVerifier string) *httptest.ResponseRecorder {
		const tokenURL = "https://sso.example.com/realms/realm-a/token"
		send := func(nonce string) *httptest.ResponseRecorder {
			assertion, err := fakes.SignClientAssertion(clientPriv, clientKID, "client-a", "https://sso.example.com/realms/realm-a", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatalf("SignClientAssertion: %v", err)
			}
			proof, err := fakes.SignDPoPProof(dpopPriv, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				t.Fatalf("SignDPoPProof: %v", err)
			}
			form := url.Values{
				"grant_type":            {"authorization_code"},
				"code":                  {authCode},
				"redirect_uri":          {redirectURI},
				"code_verifier":         {codeVerifier},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion":      {assertion},
			}
			req := httptest.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", proof)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}
		rec := send("")
		if rec.Code == http.StatusBadRequest && rec.Header().Get("DPoP-Nonce") != "" {
			rec = send(rec.Header().Get("DPoP-Nonce"))
		}
		return rec
	}

	// Verify HTTP Basic auth is strictly rejected without consuming the authorization code.
	basicForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	reqBasic := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/realm-a/token", strings.NewReader(basicForm.Encode()))
	reqBasic.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBasic.SetBasicAuth("client-a", "super-client-secret")
	recBasic := httptest.NewRecorder()
	handler.ServeHTTP(recBasic, reqBasic)
	if recBasic.Code != http.StatusUnauthorized || !strings.Contains(recBasic.Body.String(), "invalid_client") {
		t.Fatalf("expected 401 invalid_client for Basic auth, got %d: %s", recBasic.Code, recBasic.Body.String())
	}

	recToken := tokenReq(code, verifier)
	if recToken.Code != http.StatusOK {
		t.Fatalf("expected 200 on token exchange, got %d: %s", recToken.Code, recToken.Body.String())
	}
	var tokenResp zoidc.AccessTokenResponse
	if err := json.Unmarshal(recToken.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokenResp.IDToken == "" || tokenResp.AccessToken == "" || tokenResp.TokenType != "DPoP" {
		t.Fatalf("expected DPoP token_type with id_token and access_token, got %+v", tokenResp)
	}

	// Verify /userinfo requires DPoP and rejects Bearer
	uiBearer := httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/realm-a/userinfo", nil)
	uiBearer.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	recUIBearer := httptest.NewRecorder()
	handler.ServeHTTP(recUIBearer, uiBearer)
	if recUIBearer.Code != http.StatusUnauthorized || !strings.Contains(recUIBearer.Header().Get("WWW-Authenticate"), "DPoP") {
		t.Fatalf("expected 401 DPoP challenge for Bearer /userinfo, got %d %v", recUIBearer.Code, recUIBearer.Header())
	}

	uiProof, err := fakes.SignDPoPProof(dpopPriv, http.MethodGet, "https://sso.example.com/realms/realm-a/userinfo", "", httpsec.ComputeATH(tokenResp.AccessToken), uuid.NewV7().String(), time.Now())
	if err != nil {
		t.Fatalf("SignDPoPProof userinfo: %v", err)
	}
	uiDPoP := httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/realm-a/userinfo", nil)
	uiDPoP.Header.Set("Authorization", "DPoP "+tokenResp.AccessToken)
	uiDPoP.Header.Set("DPoP", uiProof)
	recUIDPoP := httptest.NewRecorder()
	handler.ServeHTTP(recUIDPoP, uiDPoP)
	if recUIDPoP.Code != http.StatusOK {
		t.Fatalf("expected 200 on DPoP /userinfo, got %d: %s", recUIDPoP.Code, recUIDPoP.Body.String())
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
	realmID := uuid.NewV7()
	repo := fakes.NewMemoryPoCRepository()
	repo.RegisterRealmKey(realmID, generateTestES256Key(t, "kid-cors"))
	repo.RegisterAllowedOrigin(realmID, "https://spa.example.com")
	secStore := fakes.NewMemorySecurityStore()
	handler, err := NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL: "https://sso.example.com",
		Lookup:        memoryRealmLookup{"realm-a": {ID: realmID, Slug: "realm-a"}},
		Repository:    repo,
		Tx:            &fakes.TxManager{},
		ClientKeys:    secStore,
		Replay:        secStore,
		DPoPNonces:    secStore,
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

// denyingLimiter refuses configured policies and records every (policy, subjects) call.
type denyingLimiter struct {
	denyPolicies map[outbound.RateLimitPolicy]bool
	calls        []outbound.RateLimitPolicy
}

func (d *denyingLimiter) Allow(_ context.Context, policy outbound.RateLimitPolicy, _ uuid.UUID, _ ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	d.calls = append(d.calls, policy)
	if d.denyPolicies[policy] {
		return outbound.RateLimitDecision{Allowed: false, RetryAfter: 17 * time.Second, Dimension: outbound.DimIPPrefix}, nil
	}
	return outbound.RateLimitDecision{Allowed: true}, nil
}

func (d *denyingLimiter) Refund(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) error {
	return nil
}

func TestTokenAndIntrospectionEndpointsAreRateLimited(t *testing.T) {
	realmID := uuid.NewV7()
	repo := fakes.NewMemoryPoCRepository()
	repo.RegisterRealmKey(realmID, generateTestES256Key(t, "kid-limited"))
	limiter := &denyingLimiter{
		denyPolicies: map[outbound.RateLimitPolicy]bool{
			outbound.PolicyOIDCToken:      true,
			outbound.PolicyOIDCIntrospect: true,
			outbound.PolicyOIDCRevoke:     true,
			outbound.PolicyOIDCAuthorize:  true,
			outbound.PolicyOIDCUserInfo:   true,
		},
	}
	secStore := fakes.NewMemorySecurityStore()
	handler, err := NewMultiRealmHandler(ProviderConfig{
		PublicBaseURL:   "https://sso.example.com",
		Lookup:          memoryRealmLookup{"limited": {ID: realmID, Slug: "limited"}},
		Repository:      repo,
		Tx:              &fakes.TxManager{},
		ClientKeys:      secStore,
		Replay:          secStore,
		DPoPNonces:      secStore,
		EndpointLimiter: limiter,
	})
	if err != nil {
		t.Fatalf("NewMultiRealmHandler: %v", err)
	}
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodPost, "/token"},
		{http.MethodPost, "/introspect"},
		{http.MethodPost, "/revoke"},
		{http.MethodGet, "/authorize?client_id=spa"},
		{http.MethodGet, "/userinfo"},
	} {
		req := httptest.NewRequest(tc.method, "https://sso.example.com/realms/limited"+tc.path, strings.NewReader("grant_type=authorization_code"))
		if tc.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "17" {
			t.Fatalf("%s: expected 429 with dynamic Retry-After=17, got %d Retry-After=%q %s", tc.path, rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "https://sso.example.com/realms/limited/.well-known/openid-configuration", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery under public.read allowed should succeed: %d", rec.Code)
	}
}
