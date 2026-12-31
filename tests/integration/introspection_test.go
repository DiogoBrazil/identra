package integration

import (
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	zitadel "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// TestPostgreSQL19IntrospectionOnlyForOwnerOrAudience checks that a confidential client can learn
// about a token only when it issued the token or is one of the token's audiences. Any other client
// of the realm is told the token is inactive.
func TestPostgreSQL19IntrospectionOnlyForOwnerOrAudience(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "introspect")
	custodian := credentialTestAdmin(t, f.ctx, f.pool, true)
	lr := f.realms["introspect"]

	type confidentialClient struct {
		res  inbound.CreateClientResult
		priv *ecdsa.PrivateKey
		kid  string
	}
	confidential := func(clientID string) confidentialClient {
		t.Helper()
		res, err := f.clientSvc.Create(f.ctx, lr.realm.ID, "administrator", nil, inbound.CreateClientParams{
			ClientID: clientID, Name: clientID, ClientType: cliententity.TypeConfidential,
			RedirectURIs: []string{lifecycleRedirect}, AllowedScopes: []string{"openid"},
		})
		if err != nil {
			t.Fatal(err)
		}
		priv, err := fakes.GenerateTestP256Key()
		if err != nil {
			t.Fatal(err)
		}
		kid := clientID + "-k1"
		if _, err := f.clientSvc.RegisterPublicKey(f.ctx, lr.realm.ID, "administrator", &custodian, inbound.RegisterClientKeyParams{
			ClientRefID: res.Client.ID,
			Purpose:     cliententity.KeyPurposeClientAuth,
			KID:         kid,
			PublicJWK:   fakes.PublicJWKBytes(&priv.PublicKey, kid),
		}); err != nil {
			t.Fatal(err)
		}
		return confidentialClient{res: res, priv: priv, kid: kid}
	}
	api := confidential("orders-api")
	stranger := confidential("unrelated-app")

	observer := f.observer(lr.realm.ID)
	if _, err := observer.Exec(f.ctx, `UPDATE clients SET audiences = ARRAY['orders-api'] WHERE id = $1`, lr.client.ID); err != nil {
		t.Fatal(err)
	}
	sessionID, _ := f.newSession(lr, 20*time.Minute, 10*time.Minute)
	tokens := f.issueTokens(lr, sessionID, "openid")

	issuer := "https://sso.example.test/realms/" + lr.realm.Slug
	introspect := func(caller confidentialClient) zitadel.IntrospectionResponse {
		t.Helper()
		assertion, err := fakes.SignClientAssertion(caller.priv, caller.kid, caller.res.Client.ClientID, issuer, uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, issuer+"/introspect",
			strings.NewReader(url.Values{
				"token":                 {tokens.AccessToken},
				"client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer},
				"client_assertion":      {assertion},
			}.Encode())).WithContext(f.ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("introspection by %s: HTTP %d %s", caller.res.Client.ClientID, rec.Code, rec.Body.String())
		}
		var resp zitadel.IntrospectionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Legacy HTTP Basic on /introspect must be rejected.
	basicReq := httptest.NewRequest(http.MethodPost, issuer+"/introspect",
		strings.NewReader(url.Values{"token": {tokens.AccessToken}}.Encode())).WithContext(f.ctx)
	basicReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	basicReq.SetBasicAuth("orders-api", "legacy-secret")
	basicRec := httptest.NewRecorder()
	f.handler.ServeHTTP(basicRec, basicReq)
	if basicRec.Code != http.StatusUnauthorized || !strings.Contains(basicRec.Body.String(), "invalid_client") {
		t.Fatalf("expected 401 invalid_client for Basic auth on /introspect, got %d %s", basicRec.Code, basicRec.Body.String())
	}

	got := introspect(api)
	if !got.Active || got.ClientID != lr.client.ClientID {
		t.Fatalf("the API named in aud must see the token as active, got %+v", got)
	}
	// The sign-in time of the session, the same instant the JWT access token carries.
	if at, _ := jwtClaims(t, tokens.AccessToken)["auth_time"].(float64); got.AuthTime.AsTime().Unix() != int64(at) || at == 0 {
		t.Fatalf("introspection auth_time = %v, token auth_time = %v", got.AuthTime, at)
	}
	if got := introspect(stranger); got.Active || got.Subject != "" || got.ClientID != "" {
		t.Fatalf("an unrelated client must only learn that the token is inactive, got %+v", got)
	}

	// The issuing client keeps its view (checked at the repository: the fixture client is public and
	// cannot authenticate to /introspect).
	claims := jwtClaims(t, tokens.AccessToken)
	var owner zitadel.IntrospectionResponse
	if err := f.repo.SetIntrospectionFromToken(f.ctx, lr.realm.ID, &owner, claims["jti"].(string), claims["sub"].(string), lr.client.ClientID); err != nil {
		t.Fatalf("the owner must be allowed to introspect its token: %v", err)
	}
}

// TestPostgreSQL19RealmAllowsOriginOnlyForActiveClients backs the CORS policy: an origin is allowed
// when an active client of the same realm lists it.
func TestPostgreSQL19RealmAllowsOriginOnlyForActiveClients(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "cors-a", "cors-b")
	a, b := f.realms["cors-a"], f.realms["cors-b"]
	observer := f.observer(a.realm.ID)
	if _, err := observer.Exec(f.ctx, `UPDATE clients SET allowed_origins = ARRAY['https://spa.example.test'] WHERE id = $1`, a.client.ID); err != nil {
		t.Fatal(err)
	}
	check := func(realm *lifecycleRealm, origin string) bool {
		t.Helper()
		ok, err := f.repo.RealmAllowsOrigin(f.ctx, realm.realm.ID, origin)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !check(a, "https://spa.example.test") {
		t.Fatal("registered origin must be allowed in its realm")
	}
	if check(a, "https://other.example.test") || check(b, "https://spa.example.test") {
		t.Fatal("unregistered origins and other realms' origins must be refused")
	}
	if _, err := observer.Exec(f.ctx, `UPDATE clients SET status = 'disabled' WHERE id = $1`, a.client.ID); err != nil {
		t.Fatal(err)
	}
	if check(a, "https://spa.example.test") {
		t.Fatal("a disabled client's origins must not be allowed")
	}
}
