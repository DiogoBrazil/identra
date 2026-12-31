package management

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// fakeVerifier accepts "token-<client_id>" and grants the scopes registered for it.
type fakeVerifier struct {
	scopes  map[string][]string
	dpopJKT string
}

func (f fakeVerifier) Verify(_ context.Context, raw string) (Token, error) {
	clientID, ok := strings.CutPrefix(raw, "token-")
	scopes, known := f.scopes[clientID]
	if !ok || !known {
		return Token{}, errors.New("invalid token")
	}
	return Token{ClientID: clientID, Scopes: scopes, DPoPJKT: f.dpopJKT}, nil
}

type fakeClients struct {
	inbound.ClientUseCase
	byID      map[uuid.UUID]cliententity.Client
	updated   *outbound.ClientUpdateParams
	actorType string
}

func (f *fakeClients) GetByClientID(_ context.Context, _ uuid.UUID, clientID string) (cliententity.Client, error) {
	for _, c := range f.byID {
		if c.ClientID == clientID {
			return c, nil
		}
	}
	return cliententity.Client{}, cliententity.ErrClientNotFound
}

func (f *fakeClients) GetByID(_ context.Context, _ uuid.UUID, id uuid.UUID) (cliententity.Client, error) {
	c, ok := f.byID[id]
	if !ok {
		return cliententity.Client{}, cliententity.ErrClientNotFound
	}
	return c, nil
}

func (f *fakeClients) Update(_ context.Context, _ uuid.UUID, actorType string, _ *uuid.UUID, params outbound.ClientUpdateParams) (cliententity.Client, error) {
	f.updated, f.actorType = &params, actorType
	return f.byID[params.ID], nil
}

type fakeIdentity struct {
	schemaErr error
	inbound.IdentityUseCase
	user      identityentity.User
	schema    identityentity.SchemaVersion
	deleted   bool
	actor     string
	byLogin   map[string]identityentity.User // keyed by lower-case identifier
	lookupErr error
}

func (f *fakeIdentity) LookupByLoginIdentifier(_ context.Context, _ uuid.UUID, raw string) (identityentity.User, error) {
	if f.lookupErr != nil {
		return identityentity.User{}, f.lookupErr
	}
	u, ok := f.byLogin[strings.ToLower(raw)]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	return u, nil
}

func (f *fakeIdentity) GetUser(_ context.Context, _ uuid.UUID, id uuid.UUID) (identityentity.User, error) {
	if id != f.user.ID {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	return f.user, nil
}

func (f *fakeIdentity) ListUsers(context.Context, uuid.UUID, int, int, bool) ([]identityentity.User, error) {
	return []identityentity.User{f.user}, nil
}

func (f *fakeIdentity) GetPublishedSchema(context.Context, uuid.UUID) (identityentity.SchemaVersion, error) {
	return f.schema, f.schemaErr
}

func (f *fakeIdentity) DeleteUser(_ context.Context, _ uuid.UUID, actorType string, _ *uuid.UUID, _ uuid.UUID, _ int) error {
	f.deleted, f.actor = true, actorType
	return nil
}

type fakeRealms struct {
	lookupErr error
	inbound.RealmUseCase
	updated  *outbound.RealmUpdateParams
	settings realmentity.Settings
}

func (f *fakeRealms) GetByID(_ context.Context, id uuid.UUID) (realmentity.Realm, error) {
	return realmentity.Realm{ID: id, Slug: "acme", Version: 3, Settings: f.settings}, f.lookupErr
}

func (f *fakeRealms) Update(_ context.Context, _ string, _ *uuid.UUID, params outbound.RealmUpdateParams) (realmentity.Realm, error) {
	f.updated = &params
	return realmentity.Realm{ID: params.ID, Version: params.ExpectedVersion + 1}, nil
}

type recordingAudit struct {
	inbound.AuditUseCase
	events []auditentity.Event
}

func (a *recordingAudit) Record(_ context.Context, ev auditentity.Event) error {
	a.events = append(a.events, ev)
	return nil
}

type harness struct {
	httpPriv *ecdsa.PrivateKey
	h        *Handler
	realmID  uuid.UUID
	clients  *fakeClients
	identity *fakeIdentity
	realms   *fakeRealms
	audit    *recordingAudit
	dpopPriv *ecdsa.PrivateKey
	secStore *fakes.MemorySecurityStore
	svc      cliententity.Client // the caller: a service account
	other    cliententity.Client // a regular confidential client
	otherSvc cliententity.Client // another service account
}

func serviceAccount(perms ...string) cliententity.Settings {
	return cliententity.Settings{ServiceAccount: &cliententity.ServiceAccount{Enabled: true, Permissions: perms}}
}

func newHarness(tokenScopes []string, perms ...string) *harness {
	dpopPriv, err := fakes.GenerateTestP256Key()
	if err != nil {
		panic(err)
	}
	secStore := fakes.NewMemorySecurityStore()
	t := &harness{realmID: uuid.NewV7(), dpopPriv: dpopPriv, secStore: secStore}
	t.svc = cliententity.Client{ID: uuid.NewV7(), ClientID: "svc", ClientType: cliententity.TypeConfidential, Status: cliententity.StatusActive, Settings: serviceAccount(perms...), Version: 1}
	t.other = cliententity.Client{ID: uuid.NewV7(), ClientID: "web", ClientType: cliententity.TypeConfidential, Status: cliententity.StatusActive, Version: 4}
	t.otherSvc = cliententity.Client{ID: uuid.NewV7(), ClientID: "svc2", ClientType: cliententity.TypeConfidential, Status: cliententity.StatusActive, Settings: serviceAccount(cliententity.PermissionUsersRead), Version: 2}
	t.httpPriv, err = fakes.GenerateTestP256Key()
	if err != nil {
		panic(err)
	}
	secStore.RegisterKey(t.realmID, t.svc.ClientID, t.svc.ID, cliententity.KeyPurposeHTTPSignature, "h1", &t.httpPriv.PublicKey)
	t.clients = &fakeClients{byID: map[uuid.UUID]cliententity.Client{t.svc.ID: t.svc, t.other.ID: t.other, t.otherSvc.ID: t.otherSvc}}
	t.identity = &fakeIdentity{
		user: identityentity.User{ID: uuid.NewV7(), Version: 2, Attributes: map[string]any{"name": "Alice", "email": "alice@example.com", "cpf": "123"}},
		schema: identityentity.SchemaVersion{Definition: identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
			{Name: "name"}, {Name: "email"}, {Name: "cpf", Sensitive: true},
		}}},
	}
	t.realms = &fakeRealms{}
	t.audit = &recordingAudit{}
	t.h = NewHandler(Deps{
		Verifier:     fakeVerifier{scopes: map[string][]string{"svc": tokenScopes, "svc2": {cliententity.PermissionUsersRead}}, dpopJKT: fakes.DPoPJKT(&dpopPriv.PublicKey)},
		Signatures:   &httpsec.MessageSignatureVerifier{Keys: secStore},
		DPoPVerifier: httpsec.NewDPoPVerifier(secStore, secStore, secStore),
		Tx:           &fakes.TxManager{}, Idempotency: secStore,
		Clients: t.clients, Identity: t.identity, Realms: t.realms, Audit: t.audit,
	})
	return t
}

func (t *harness) do(method, path, token, body string, headers ...string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, "https://sso"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, "https://sso"+path, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "DPoP "+token)
		htu := "https://sso/realms/acme" + path
		if q := strings.IndexByte(htu, '?'); q >= 0 {
			htu = htu[:q]
		}
		proof, _ := fakes.SignDPoPProof(t.dpopPriv, method, htu, "", httpsec.ComputeATH(token), uuid.NewV7().String(), time.Now())
		req.Header.Set("DPoP", proof)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	ctx := oidcentity.WithRealmContext(req.Context(), oidcentity.RealmContext{ID: t.realmID, Slug: "acme", Issuer: "https://sso/realms/acme"})
	escapedPath := "/realms/acme" + req.URL.EscapedPath()
	ctx = oidcentity.WithRequestTarget(ctx, oidcentity.RequestTarget{
		Method:      method,
		Scheme:      "https",
		Authority:   "sso",
		EscapedPath: escapedPath,
		RawQuery:    req.URL.RawQuery,
	})
	if token != "" {
		original := req.Clone(ctx)
		original.URL.Path = escapedPath
		if err := fakes.SignManagementRequest(original, t.httpPriv, "h1"); err != nil {
			panic(err)
		}
		req.Header = original.Header
		req.Body = original.Body
	}
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, req.WithContext(ctx))
	return rec
}

func TestAuthentication(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
	for name, token := range map[string]string{"missing": "", "invalid": "garbage", "unknown client": "token-ghost"} {
		rec := h.do(http.MethodGet, "/api/v1/users", token, "")
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "DPoP") {
			t.Errorf("%s token: got %d headers=%v", name, rec.Code, rec.Header())
		}
	}
	// Bearer must be rejected even with a valid token string.
	bearerReq := httptest.NewRequest(http.MethodGet, "https://sso/api/v1/users", nil)
	bearerReq.Header.Set("Authorization", "Bearer token-svc")
	bearerCtx := oidcentity.WithRealmContext(bearerReq.Context(), oidcentity.RealmContext{ID: h.realmID, Slug: "acme", Issuer: "https://sso/realms/acme"})
	bearerCtx = oidcentity.WithRequestTarget(bearerCtx, oidcentity.RequestTarget{Method: http.MethodGet, Scheme: "https", Authority: "sso", EscapedPath: "/realms/acme/api/v1/users"})
	bearerRec := httptest.NewRecorder()
	h.h.ServeHTTP(bearerRec, bearerReq.WithContext(bearerCtx))
	if bearerRec.Code != http.StatusUnauthorized || !strings.Contains(bearerRec.Header().Get("WWW-Authenticate"), "DPoP") {
		t.Fatalf("Bearer must be rejected with 401 DPoP challenge: %d %v", bearerRec.Code, bearerRec.Header())
	}
	if rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", ""); rec.Code != http.StatusOK {
		t.Fatalf("valid DPoP token: %d %s", rec.Code, rec.Body.String())
	}
}

func TestLiveClientChecks(t *testing.T) {
	cases := map[string]func(c *cliententity.Client){
		"disabled client":          func(c *cliententity.Client) { c.Status = cliententity.StatusDisabled },
		"service account disabled": func(c *cliententity.Client) { c.Settings.ServiceAccount.Enabled = false },
		"became public":            func(c *cliententity.Client) { c.ClientType = cliententity.TypePublic },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
			c := h.clients.byID[h.svc.ID]
			mutate(&c)
			h.clients.byID[h.svc.ID] = c
			if rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", ""); rec.Code != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401", rec.Code)
			}
		})
	}
}

func TestPermissionMustBeInTokenAndStillGranted(t *testing.T) {
	// Withdrawn after the token was issued: the token still lists it, the client no longer has it.
	h := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionClientsRead)
	rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "insufficient_scope") {
		t.Fatalf("withdrawn permission: got %d", rec.Code)
	}
	if len(h.audit.events) != 1 || h.audit.events[0].ActorType != auditentity.ActorClient || h.audit.events[0].Outcome != auditentity.OutcomeDenied {
		t.Fatalf("denied access not audited: %+v", h.audit.events)
	}
	// Granted now, but not requested in this token.
	h = newHarness([]string{cliententity.PermissionClientsRead}, cliententity.PermissionUsersRead, cliententity.PermissionClientsRead)
	if rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("scope missing from token: got %d", rec.Code)
	}
	// Read does not imply write.
	h = newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
	if rec := h.do(http.MethodDelete, "/api/v1/users/"+h.identity.user.ID.String(), "token-svc", "", "If-Match", `"2"`); rec.Code != http.StatusForbidden {
		t.Fatalf("delete with read permission: got %d", rec.Code)
	}
}

func TestUserReadsMaskSensitiveAttributes(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionUsersRead}, cliententity.PermissionUsersRead)
	rec := h.do(http.MethodGet, "/api/v1/users/"+h.identity.user.ID.String(), "token-svc", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get user: %d %s", rec.Code, rec.Body.String())
	}
	var u identityentity.User
	if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil {
		t.Fatal(err)
	}
	if u.Attributes["name"] != "Alice" || u.Attributes["email"] != "alice@example.com" || u.Attributes["cpf"] != "[SENSITIVE]" {
		t.Fatalf("attributes = %v", u.Attributes)
	}
	if h.identity.user.Attributes["cpf"] != "123" {
		t.Fatal("masking changed the stored user")
	}
	if rec := h.do(http.MethodGet, "/api/v1/users/"+uuid.NewV7().String(), "token-svc", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown user: got %d", rec.Code)
	}
}

func TestUserDeleteIsAuditedAsClient(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionUsersWrite}, cliententity.PermissionUsersWrite)
	path := "/api/v1/users/" + h.identity.user.ID.String()
	if rec := h.do(http.MethodDelete, path, "token-svc", ""); rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("delete without If-Match: got %d", rec.Code)
	}
	if rec := h.do(http.MethodDelete, path, "token-svc", "", "If-Match", `"2"`); rec.Code != http.StatusNoContent || !h.identity.deleted || h.identity.actor != auditentity.ActorClient {
		t.Fatalf("delete: code=%d deleted=%v actor=%q", rec.Code, h.identity.deleted, h.identity.actor)
	}
}

func TestClientWritesCannotEscalate(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionClientsWrite}, cliententity.PermissionClientsWrite)
	ifMatch := []string{"If-Match", `"4"`}
	cases := []struct {
		name, method, path, body string
	}{
		{"update itself", http.MethodPatch, "/api/v1/clients/" + h.svc.ID.String(), `{"name":"x"}`},
		{"update a service account", http.MethodPatch, "/api/v1/clients/" + h.otherSvc.ID.String(), `{"name":"x"}`},
		{"delete a service account", http.MethodDelete, "/api/v1/clients/" + h.otherSvc.ID.String(), ""},
		{"grant a service account", http.MethodPatch, "/api/v1/clients/" + h.other.ID.String(), `{"settings":{"service_account":{"enabled":true,"permissions":["identra:realm:write"]}}}`},
		{"create a service account", http.MethodPost, "/api/v1/clients", `{"client_id":"evil","name":"evil","client_type":"confidential","settings":{"service_account":{"enabled":true,"permissions":["identra:clients:write"]}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if rec := h.do(tc.method, tc.path, "token-svc", tc.body, ifMatch...); rec.Code != http.StatusForbidden {
				t.Fatalf("got %d %s, want 403", rec.Code, rec.Body.String())
			}
		})
	}
	if h.clients.updated != nil {
		t.Fatal("a refused request reached the use case")
	}

	// A regular client in the realm can be changed, attributed to the service account.
	rec := h.do(http.MethodPatch, "/api/v1/clients/"+h.other.ID.String(), "token-svc", `{"name":"renamed"}`, ifMatch...)
	if rec.Code != http.StatusOK || h.clients.updated == nil || h.clients.actorType != auditentity.ActorClient || h.clients.updated.ExpectedVersion != 4 {
		t.Fatalf("update regular client: code=%d params=%+v actor=%q", rec.Code, h.clients.updated, h.clients.actorType)
	}

	if rec := h.do(http.MethodPost, "/api/v1/clients/"+h.other.ID.String()+"/secrets/rotate", "token-svc", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("removed secret rotation route: got %d", rec.Code)
	}
}

func TestRealmUpdateCannotChangeStatus(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionRealmWrite}, cliententity.PermissionRealmWrite)
	if rec := h.do(http.MethodPatch, "/api/v1/realm", "token-svc", `{"version":3,"status":"disabled"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("status change: got %d", rec.Code)
	}
	rec := h.do(http.MethodPatch, "/api/v1/realm", "token-svc", `{"version":3,"display_name":"Acme"}`)
	if rec.Code != http.StatusOK || h.realms.updated == nil || h.realms.updated.ID != h.realmID || h.realms.updated.Status != nil {
		t.Fatalf("update realm: code=%d params=%+v", rec.Code, h.realms.updated)
	}
}

func TestRealmUpdateSubtitleButNoLogoRoutes(t *testing.T) {
	h := newHarness([]string{cliententity.PermissionRealmWrite}, cliententity.PermissionRealmWrite)
	rec := h.do(http.MethodPatch, "/api/v1/realm", "token-svc", `{"version":3,"subtitle":"Portal do cliente"}`)
	if rec.Code != http.StatusOK || h.realms.updated == nil || h.realms.updated.Subtitle == nil || *h.realms.updated.Subtitle != "Portal do cliente" {
		t.Fatalf("update subtitle: code=%d params=%+v", rec.Code, h.realms.updated)
	}
	if rec := h.do(http.MethodPatch, "/api/v1/realm", "token-svc", `{"version":3,"theme":{"logo_base64":"iVBORw0KGgo="}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("theme.logo_* is no longer accepted: got %d", rec.Code)
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		if rec := h.do(method, "/api/v1/realm/logo", "token-svc", ""); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /realm/logo: the logo is managed only by administrators, got %d", method, rec.Code)
		}
	}
}

func TestUnknownRouteAndRateLimit(t *testing.T) {
	h := newHarness(nil)
	if rec := h.do(http.MethodGet, "/api/v1/realms", "token-svc", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("other realms are not reachable: got %d", rec.Code)
	}
	h.h.deps.Limiter = denyAll{}
	rec := h.do(http.MethodGet, "/api/v1/users", "token-svc", "")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("rate limit: got %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

type denyAll struct{}

func (denyAll) Allow(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	return outbound.RateLimitDecision{Allowed: false, RetryAfter: 12 * time.Second, Dimension: outbound.DimIPPrefix}, nil
}

func (denyAll) Refund(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) error {
	return nil
}

func TestProfileDependencyFailures(t *testing.T) {
	perms := []string{cliententity.PermissionUsersRead, cliententity.PermissionUsersWrite}
	h := newHarness(perms, perms...)
	path := "/api/v1/users/" + h.identity.user.ID.String()
	h.identity.schemaErr = errors.New("schema unavailable")
	rec := h.do("GET", path, "token-svc", "")
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "cpf") {
		t.Fatalf("unsafe response %d %s", rec.Code, rec.Body.String())
	}
	h.realms.lookupErr = errors.New("realm unavailable")
	rec = h.do("PATCH", path, "token-svc", `{"version":2,"attributes":{"email":"new@example.test"}}`)
	if rec.Code != 500 {
		t.Fatalf("realm lookup status %d %s", rec.Code, rec.Body.String())
	}
}
