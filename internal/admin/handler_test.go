package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/realm"
)

func setupAdminHandlerTest(t *testing.T) (*Handler, *Service, *realm.Service, *memoryAdminRepo, *http.ServeMux) {
	t.Helper()
	adminRepo := newMemoryAdminRepo()
	realmRepo := newMemoryRealmRepo()
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, err := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	auditSvc := audit.NewService(noopAuditRepo{})
	adminSvc := NewService(adminRepo, hasher, cipher, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)
	handler := NewHandler(adminSvc, realmSvc, nil, nil, auditSvc, false)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	return handler, adminSvc, realmSvc, adminRepo, mux
}

func TestAdminRESTAuthorizationCSRFAndOptimisticLocking(t *testing.T) {
	ctx := context.Background()
	_, adminSvc, realmSvc, adminRepo, mux := setupAdminHandlerTest(t)

	// Bootstrap global admin
	_, err := adminSvc.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Login as global admin
	loginBody := `{"email":"global@example.com","password":"global-admin-strong-password-1"}`
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(loginBody))
	recLogin := httptest.NewRecorder()
	mux.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d: %s", recLogin.Code, recLogin.Body.String())
	}
	var loginResp struct {
		CSRFToken string       `json:"csrf_token"`
		Actor     SessionActor `json:"actor"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &loginResp)
	var sessCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == AdminSessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || loginResp.CSRFToken == "" {
		t.Fatal("expected session cookie and csrf_token on login")
	}

	// 1. CSRF rejection when X-CSRF-Token is missing
	createPayload := `{"slug":"company-a","display_name":"Company A"}`
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms", bytes.NewBufferString(createPayload))
	reqNoCSRF.AddCookie(sessCookie)
	recNoCSRF := httptest.NewRecorder()
	mux.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF header missing, got %d", recNoCSRF.Code)
	}
	if recNoCSRF.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("expected RFC 9457 application/problem+json, got %q", recNoCSRF.Header().Get("Content-Type"))
	}

	// 2. Create Realm A and Realm B as global admin
	createRealm := func(slug, name string) realm.Realm {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms", bytes.NewBufferString(`{"slug":"`+slug+`","display_name":"`+name+`"}`))
		req.AddCookie(sessCookie)
		req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 creating %s, got %d: %s", slug, rec.Code, rec.Body.String())
		}
		var out realm.Realm
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	realmA := createRealm("company-a", "Company A")
	realmB := createRealm("company-b", "Company B")

	// 3. Optimistic concurrency: stale If-Match returns 412 Precondition Failed
	reqPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String(), bytes.NewBufferString(`{"display_name":"Updated A"}`))
	reqPatch.AddCookie(sessCookie)
	reqPatch.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	reqPatch.Header.Set("If-Match", `"99"`)
	recPatch := httptest.NewRecorder()
	mux.ServeHTTP(recPatch, reqPatch)
	if recPatch.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 Precondition Failed for stale If-Match, got %d: %s", recPatch.Code, recPatch.Body.String())
	}

	// 4. Reject unknown field (e.g. attempt to mutate immutable slug)
	reqSlugPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String(), bytes.NewBufferString(`{"slug":"hacked","version":1}`))
	reqSlugPatch.AddCookie(sessCookie)
	reqSlugPatch.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	recSlugPatch := httptest.NewRecorder()
	mux.ServeHTTP(recSlugPatch, reqSlugPatch)
	if recSlugPatch.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when attempting to patch immutable slug, got %d", recSlugPatch.Code)
	}

	// 5. Realm Admin isolation: assigned to Realm A, gets 403 on Realm B and on POST /realms
	raHash, _ := adminSvc.hasher.Hash(ctx, "realm-admin-strong-password-1")
	raID := uuid.New()
	_, err = adminRepo.CreateAdmin(ctx, Administrator{
		ID:            raID,
		Email:         "ra@example.com",
		PasswordHash:  raHash,
		IsGlobalAdmin: false,
		Enabled:       true,
		Version:       1,
	}, audit.Event{})
	if err != nil {
		t.Fatalf("create realm admin: %v", err)
	}
	_ = adminRepo.AssignRealmAdmin(ctx, raID, realmA.ID, audit.Event{})

	reqRALogin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(`{"email":"ra@example.com","password":"realm-admin-strong-password-1"}`))
	recRALogin := httptest.NewRecorder()
	mux.ServeHTTP(recRALogin, reqRALogin)
	if recRALogin.Code != http.StatusOK {
		t.Fatalf("realm admin login failed: %d", recRALogin.Code)
	}
	var raResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(recRALogin.Body.Bytes(), &raResp)
	raCookie := recRALogin.Result().Cookies()[0]

	// Allowed to GET Realm A
	reqGetA := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmA.ID.String(), nil)
	reqGetA.AddCookie(raCookie)
	recGetA := httptest.NewRecorder()
	mux.ServeHTTP(recGetA, reqGetA)
	if recGetA.Code != http.StatusOK {
		t.Fatalf("expected realm admin to access own realm A, got %d", recGetA.Code)
	}

	// Forbidden on Realm B
	reqGetB := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String(), nil)
	reqGetB.AddCookie(raCookie)
	recGetB := httptest.NewRecorder()
	mux.ServeHTTP(recGetB, reqGetB)
	if recGetB.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when realm admin accesses realm B, got %d", recGetB.Code)
	}

	// Forbidden from creating new realm
	reqRACreate := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms", bytes.NewBufferString(`{"slug":"company-c","display_name":"C"}`))
	reqRACreate.AddCookie(raCookie)
	reqRACreate.Header.Set("X-CSRF-Token", raResp.CSRFToken)
	recRACreate := httptest.NewRecorder()
	mux.ServeHTTP(recRACreate, reqRACreate)
	if recRACreate.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when realm admin attempts to create realm, got %d", recRACreate.Code)
	}
	_ = realmSvc
}

func TestAdminRealmDisableReactivateAndSafeDeletion(t *testing.T) {
	ctx := context.Background()
	adminRepo := newMemoryAdminRepo()
	realmRepo := newMemoryRealmRepo()
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, err := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	auditSvc := audit.NewService(noopAuditRepo{})
	adminSvc := NewService(adminRepo, hasher, cipher, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)
	handler := NewHandler(adminSvc, realmSvc, nil, nil, auditSvc, false)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminSvc.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, _ := adminSvc.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "")
	cookie := &http.Cookie{Name: AdminSessionCookieName, Value: loginRes.RawSessionToken}

	rl, err := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "del-realm", DisplayName: "Delete Realm"})
	if err != nil {
		t.Fatalf("create realm: %v", err)
	}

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

	// 1. Delete while active -> 409 realm_not_disabled
	recActive := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, loginRes.RawCSRFToken, `"1"`)
	if recActive.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting active realm, got %d: %s", recActive.Code, recActive.Body.String())
	}

	// 2. POST /disable -> 200 (version becomes 2)
	recDisable := doReq(http.MethodPost, "/api/v1/admin/realms/"+rl.ID.String()+"/disable", "", cookie, loginRes.RawCSRFToken, `"1"`)
	if recDisable.Code != http.StatusOK {
		t.Fatalf("expected 200 disabling realm, got %d: %s", recDisable.Code, recDisable.Body.String())
	}
	var disabledRealm realm.Realm
	_ = json.Unmarshal(recDisable.Body.Bytes(), &disabledRealm)
	if disabledRealm.Status != realm.StatusDisabled || disabledRealm.Version != 2 {
		t.Fatalf("unexpected disabled realm: %+v", disabledRealm)
	}

	// 3. Reactivate via PATCH -> 200 (version becomes 3), then disable again -> 200 (version 4)
	recEnable := doReq(http.MethodPatch, "/api/v1/admin/realms/"+rl.ID.String(), `{"status":"active"}`, cookie, loginRes.RawCSRFToken, `"2"`)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("expected 200 reactivating realm, got %d: %s", recEnable.Code, recEnable.Body.String())
	}
	recDisable2 := doReq(http.MethodPost, "/api/v1/admin/realms/"+rl.ID.String()+"/disable", "", cookie, loginRes.RawCSRFToken, `"3"`)
	if recDisable2.Code != http.StatusOK {
		t.Fatalf("expected 200 re-disabling realm, got %d: %s", recDisable2.Code, recDisable2.Body.String())
	}

	// 4. Stale If-Match on DELETE -> 412
	recStale := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, loginRes.RawCSRFToken, `"2"`)
	if recStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale If-Match delete, got %d: %s", recStale.Code, recStale.Body.String())
	}

	// 5. Blocked when users or clients are linked -> 409 with counts
	realmRepo.mu.Lock()
	realmRepo.usersCount[rl.ID] = 3
	realmRepo.clientsCount[rl.ID] = 2
	realmRepo.mu.Unlock()

	recDep := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, loginRes.RawCSRFToken, `"4"`)
	if recDep.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting realm with dependencies, got %d: %s", recDep.Code, recDep.Body.String())
	}
	var prob ProblemDetail
	_ = json.Unmarshal(recDep.Body.Bytes(), &prob)
	if prob.UsersCount == nil || *prob.UsersCount != 3 || prob.ClientsCount == nil || *prob.ClientsCount != 2 {
		t.Fatalf("expected users_count=3 and clients_count=2 in ProblemDetail, got %+v", prob)
	}

	// 6. Realm admin forbidden from deleting realm -> 403
	raHash, _ := hasher.Hash(ctx, "realm-admin-strong-password-1")
	raID := uuid.New()
	_, _ = adminRepo.CreateAdmin(ctx, Administrator{ID: raID, Email: "ra-del@example.com", PasswordHash: raHash, Enabled: true, Version: 1}, audit.Event{})
	_ = adminRepo.AssignRealmAdmin(ctx, raID, rl.ID, audit.Event{})
	raLogin, _ := adminSvc.Authenticate(ctx, "ra-del@example.com", "realm-admin-strong-password-1", "")
	raCookie := &http.Cookie{Name: AdminSessionCookieName, Value: raLogin.RawSessionToken}

	recForbidden := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", raCookie, raLogin.RawCSRFToken, `"4"`)
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for realm_admin deleting realm, got %d", recForbidden.Code)
	}

	// 7. Clear dependencies -> DELETE succeeds (204) and GET returns 404
	realmRepo.mu.Lock()
	realmRepo.usersCount[rl.ID] = 0
	realmRepo.clientsCount[rl.ID] = 0
	realmRepo.mu.Unlock()

	recDel := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, loginRes.RawCSRFToken, `"4"`)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting empty disabled realm, got %d: %s", recDel.Code, recDel.Body.String())
	}
	recGet := doReq(http.MethodGet, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, "", "")
	if recGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after realm deletion, got %d", recGet.Code)
	}
}
