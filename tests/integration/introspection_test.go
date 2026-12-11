package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	zitadel "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// TestPostgreSQL19IntrospectionOnlyForOwnerOrAudience checks that a confidential client can learn
// about a token only when it issued the token or is one of the token's audiences. Any other client
// of the realm is told the token is inactive.
func TestPostgreSQL19IntrospectionOnlyForOwnerOrAudience(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "introspect")
	lr := f.realms["introspect"]

	confidential := func(clientID string) inbound.CreateClientResult {
		t.Helper()
		res, err := f.clientSvc.Create(f.ctx, lr.realm.ID, "administrator", nil, inbound.CreateClientParams{
			ClientID: clientID, Name: clientID, ClientType: cliententity.TypeConfidential,
			RedirectURIs: []string{lifecycleRedirect}, AllowedScopes: []string{"openid"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	api := confidential("orders-api")
	stranger := confidential("unrelated-app")

	observer := f.observer(lr.realm.ID)
	if _, err := observer.Exec(f.ctx, `UPDATE clients SET audiences = ARRAY['orders-api'] WHERE id = $1`, lr.client.ID); err != nil {
		t.Fatal(err)
	}
	sessionID, _ := f.newSession(lr, 20*time.Minute, 10*time.Minute)
	tokens := f.issueTokens(lr, sessionID, "openid")

	introspect := func(caller inbound.CreateClientResult) zitadel.IntrospectionResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://sso.example.test/realms/"+lr.realm.Slug+"/introspect",
			strings.NewReader(url.Values{"token": {tokens.AccessToken}}.Encode())).WithContext(f.ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(caller.Client.ClientID, caller.PlainSecret)
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("introspection by %s: HTTP %d %s", caller.Client.ClientID, rec.Code, rec.Body.String())
		}
		var resp zitadel.IntrospectionResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	if got := introspect(api); !got.Active || got.ClientID != lr.client.ClientID {
		t.Fatalf("the API named in aud must see the token as active, got %+v", got)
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
