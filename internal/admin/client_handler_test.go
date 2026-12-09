package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type testClientRepo struct {
	mu      sync.Mutex
	clients map[uuid.UUID]map[uuid.UUID]client.Client
	secrets map[uuid.UUID]map[uuid.UUID][]client.ClientSecret
}

func newTestClientRepo() *testClientRepo {
	return &testClientRepo{
		clients: make(map[uuid.UUID]map[uuid.UUID]client.Client),
		secrets: make(map[uuid.UUID]map[uuid.UUID][]client.ClientSecret),
	}
}

func (m *testClientRepo) Create(_ context.Context, c client.Client, initialSecretHash string, _ audit.Event) (client.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clients[c.RealmID] == nil {
		m.clients[c.RealmID] = make(map[uuid.UUID]client.Client)
		m.secrets[c.RealmID] = make(map[uuid.UUID][]client.ClientSecret)
	}
	for _, ex := range m.clients[c.RealmID] {
		if ex.ClientID == c.ClientID {
			return client.Client{}, client.ErrClientConflict
		}
	}
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	m.clients[c.RealmID][c.ID] = c
	if initialSecretHash != "" {
		m.secrets[c.RealmID][c.ID] = []client.ClientSecret{{ID: uuid.New(), SecretHash: initialSecretHash}}
	}
	return c, nil
}

func (m *testClientRepo) GetByID(_ context.Context, realmID, id uuid.UUID) (client.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][id]
	if !ok {
		return client.Client{}, client.ErrClientNotFound
	}
	return c, nil
}

func (m *testClientRepo) GetByClientID(_ context.Context, realmID uuid.UUID, clientID string) (client.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clients[realmID] {
		if c.ClientID == clientID {
			return c, nil
		}
	}
	return client.Client{}, client.ErrClientNotFound
}

func (m *testClientRepo) List(_ context.Context, realmID uuid.UUID, _, _ int) ([]client.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]client.Client, 0, len(m.clients[realmID]))
	for _, c := range m.clients[realmID] {
		out = append(out, c)
	}
	return out, nil
}

func (m *testClientRepo) Update(_ context.Context, realmID uuid.UUID, params client.UpdateParams, _ audit.Event) (client.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][params.ID]
	if !ok {
		return client.Client{}, client.ErrClientNotFound
	}
	if c.Version != params.ExpectedVersion {
		return client.Client{}, client.ErrClientConflict
	}
	if params.Name != nil {
		c.Name = *params.Name
	}
	if params.Status != nil {
		c.Status = *params.Status
	}
	c.Version++
	m.clients[realmID][params.ID] = c
	return c, nil
}

func (m *testClientRepo) Disable(ctx context.Context, realmID, id uuid.UUID, expectedVersion int, ev audit.Event) (client.Client, error) {
	d := client.StatusDisabled
	return m.Update(ctx, realmID, client.UpdateParams{ID: id, ExpectedVersion: expectedVersion, Status: &d}, ev)
}

func (m *testClientRepo) Delete(_ context.Context, realmID, id uuid.UUID, expectedVersion int, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[realmID][id]
	if !ok {
		return client.ErrClientNotFound
	}
	if c.Version != expectedVersion {
		return client.ErrClientConflict
	}
	delete(m.clients[realmID], id)
	delete(m.secrets[realmID], id)
	return nil
}

func (m *testClientRepo) RotateSecret(_ context.Context, realmID, clientRefID uuid.UUID, newSecretHash, _ string, _ *time.Time, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets[realmID][clientRefID] = []client.ClientSecret{{ID: uuid.New(), SecretHash: newSecretHash}}
	return nil
}

func (m *testClientRepo) ListActiveSecretHashes(_ context.Context, realmID uuid.UUID, clientID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clients[realmID] {
		if c.ClientID == clientID {
			var hashes []string
			for _, s := range m.secrets[realmID][c.ID] {
				hashes = append(hashes, s.SecretHash)
			}
			return hashes, nil
		}
	}
	return nil, nil
}

func TestAdminClientEndpointsSecretRotationAndCrossRealm(t *testing.T) {
	ctx := context.Background()
	adminRepo := newMemoryAdminRepo()
	realmRepo := newMemoryRealmRepo()
	clientRepo := newTestClientRepo()

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := crypto.NewEnvelopeCipher(masterKey)
	auditSvc := audit.NewService(noopAuditRepo{})
	adminSvc := NewService(adminRepo, hasher, cipher, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)
	clientSvc := client.NewService(clientRepo)

	handler := NewHandler(adminSvc, realmSvc, nil, clientSvc, auditSvc, false)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminSvc.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, _ := adminSvc.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "")
	cookie := &http.Cookie{Name: AdminSessionCookieName, Value: loginRes.RawSessionToken}

	realmA, _ := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "company-a", DisplayName: "Company A"})
	realmB, _ := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "company-b", DisplayName: "Company B"})

	doReq := func(method, path, body string, c *http.Cookie, csrf, ifMatch string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.AddCookie(c)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create confidential client -> returns one-time secret
	recCreate := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients",
		`{"client_id":"portal-web","name":"Portal Web","client_type":"confidential","redirect_uris":["https://portal.example.com/cb"]}`,
		cookie, loginRes.RawCSRFToken, "")
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating client, got %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var createResp client.CreateResult
	_ = json.Unmarshal(recCreate.Body.Bytes(), &createResp)
	if createResp.ClientSecret == "" {
		t.Fatal("expected one-time client_secret on creation")
	}

	// 2. Reject reserved claim mapping
	recBadClaim := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients",
		`{"client_id":"bad-app","name":"Bad","client_type":"public","redirect_uris":["https://app.example.com/cb"],"settings":{"claim_mappings":[{"source_attribute":"role","target_claim":"iss","required_scope":"profile"}]}}`,
		cookie, loginRes.RawCSRFToken, "")
	if recBadClaim.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on reserved claim mapping, got %d", recBadClaim.Code)
	}

	// 3. Stale If-Match returns 412
	recStale := doReq(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String(),
		`{"name":"Portal v2"}`, cookie, loginRes.RawCSRFToken, `"99"`)
	if recStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale If-Match, got %d", recStale.Code)
	}

	// 4. Rotate secret returns new secret
	recRot := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String()+"/secrets/rotate",
		`{"grace_period_seconds":60}`, cookie, loginRes.RawCSRFToken, "")
	if recRot.Code != http.StatusOK {
		t.Fatalf("expected 200 rotating secret, got %d: %s", recRot.Code, recRot.Body.String())
	}

	// 5. Cross-realm 403 for realm_admin
	raHash, _ := hasher.Hash(ctx, "realm-admin-strong-password-1")
	raID := uuid.New()
	_, _ = adminRepo.CreateAdmin(ctx, Administrator{ID: raID, Email: "ra-cl@example.com", PasswordHash: raHash, Enabled: true, Version: 1}, audit.Event{})
	_ = adminRepo.AssignRealmAdmin(ctx, raID, realmA.ID, audit.Event{})
	raLogin, _ := adminSvc.Authenticate(ctx, "ra-cl@example.com", "realm-admin-strong-password-1", "")
	raCookie := &http.Cookie{Name: AdminSessionCookieName, Value: raLogin.RawSessionToken}

	recCross := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/clients", "", raCookie, "", "")
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm access for realm_admin, got %d", recCross.Code)
	}

	// 6. Disable client via POST /disable -> 200, then reactivate via PATCH -> 200
	clientPath := "/api/v1/admin/realms/" + realmA.ID.String() + "/clients/" + createResp.Client.ID.String()
	recDisable := doReq(http.MethodPost, clientPath+"/disable", "", cookie, loginRes.RawCSRFToken, `"1"`)
	if recDisable.Code != http.StatusOK {
		t.Fatalf("expected 200 disabling client, got %d: %s", recDisable.Code, recDisable.Body.String())
	}
	var disabledClient client.Client
	_ = json.Unmarshal(recDisable.Body.Bytes(), &disabledClient)
	if disabledClient.Status != client.StatusDisabled || disabledClient.Version != 2 {
		t.Fatalf("unexpected disabled client: %+v", disabledClient)
	}

	recEnable := doReq(http.MethodPatch, clientPath, `{"status":"active"}`, cookie, loginRes.RawCSRFToken, `"2"`)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("expected 200 reactivating client, got %d: %s", recEnable.Code, recEnable.Body.String())
	}

	// 7. Cross-realm DELETE -> 403; stale If-Match DELETE -> 412; valid DELETE -> 204 & GET -> 404
	recCrossDel := doReq(http.MethodDelete, "/api/v1/admin/realms/"+realmB.ID.String()+"/clients/"+createResp.Client.ID.String(), "", raCookie, raLogin.RawCSRFToken, `"3"`)
	if recCrossDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm delete for realm_admin, got %d", recCrossDel.Code)
	}
	recStaleDel := doReq(http.MethodDelete, clientPath, "", cookie, loginRes.RawCSRFToken, `"99"`)
	if recStaleDel.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 stale If-Match delete, got %d", recStaleDel.Code)
	}
	recDel := doReq(http.MethodDelete, clientPath, "", cookie, loginRes.RawCSRFToken, `"3"`)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting client, got %d: %s", recDel.Code, recDel.Body.String())
	}
	recGet := doReq(http.MethodGet, clientPath, "", cookie, "", "")
	if recGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting client, got %d", recGet.Code)
	}
}
