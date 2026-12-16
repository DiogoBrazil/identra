package adminhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"golang.org/x/time/rate"
	"uuid"
)

func setupAdminHandlerTest(t *testing.T) (*Handler, *fakeAdminUseCase, *fakeRealmUseCase, *http.ServeMux) {
	t.Helper()
	adminUC := newFakeAdminUseCase()
	realmUC := newFakeRealmUseCase()
	auditUC := newFakeAuditUseCase()
	handler := NewHandler(Deps{
		Admin: adminUC,
		Realm: realmUC,
		Audit: auditUC,
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	return handler, adminUC, realmUC, mux
}

func TestAdminRESTAuthorizationCSRFAndOptimisticLocking(t *testing.T) {
	ctx := context.Background()
	_, adminUC, _, mux := setupAdminHandlerTest(t)

	// Bootstrap global admin
	_, err := adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Login as global admin
	loginBody := `{"email":"global@example.com","password":"global-admin-strong-password-1"}`
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(loginBody))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	mux.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d: %s", recLogin.Code, recLogin.Body.String())
	}
	var loginResp struct {
		CSRFToken string                   `json:"csrf_token"`
		Actor     adminentity.SessionActor `json:"actor"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &loginResp)
	var sessCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == sessioncookie.AdminSessionCookieName {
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
	createRealm := func(slug, name string) realmentity.Realm {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms", bytes.NewBufferString(`{"slug":"`+slug+`","display_name":"`+name+`"}`))
		req.AddCookie(sessCookie)
		req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("expected 201 creating %s, got %d: %s", slug, rec.Code, rec.Body.String())
		}
		var out realmentity.Realm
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
	adminUC.AddRealmAdmin("ra@example.com", "realm-admin-strong-password-1", realmA.ID)

	reqRALogin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(`{"email":"ra@example.com","password":"realm-admin-strong-password-1"}`))
	reqRALogin.Header.Set("Content-Type", "application/json")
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

	// Forbidden from changing the status of its own realm: only /disable, for global admins, may.
	reqRAStatus := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String(), bytes.NewBufferString(`{"status":"disabled","version":1}`))
	reqRAStatus.AddCookie(raCookie)
	reqRAStatus.Header.Set("X-CSRF-Token", raResp.CSRFToken)
	recRAStatus := httptest.NewRecorder()
	mux.ServeHTTP(recRAStatus, reqRAStatus)
	if recRAStatus.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when realm admin patches the realm status, got %d", recRAStatus.Code)
	}
}

func TestAdminRealmDisableReactivateAndSafeDeletion(t *testing.T) {
	ctx := context.Background()
	_, adminUC, realmUC, mux := setupAdminHandlerTest(t)

	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, _ := adminUC.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "", "")
	cookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: loginRes.RawSessionToken}

	rl, err := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "del-realm", DisplayName: "Delete Realm"})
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
	var disabledRealm realmentity.Realm
	_ = json.Unmarshal(recDisable.Body.Bytes(), &disabledRealm)
	if disabledRealm.Status != realmentity.StatusDisabled || disabledRealm.Version != 2 {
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
	realmUC.mu.Lock()
	realmUC.usersCount[rl.ID] = 3
	realmUC.clientsCount[rl.ID] = 2
	realmUC.mu.Unlock()

	recDep := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, loginRes.RawCSRFToken, `"4"`)
	if recDep.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting realm with dependencies, got %d: %s", recDep.Code, recDep.Body.String())
	}
	var prob dependencyProblem
	_ = json.Unmarshal(recDep.Body.Bytes(), &prob)
	if prob.UsersCount == nil || *prob.UsersCount != 3 || prob.ClientsCount == nil || *prob.ClientsCount != 2 {
		t.Fatalf("expected users_count=3 and clients_count=2 in ProblemDetail, got %+v", prob)
	}

	// 6. Realm admin forbidden from deleting realm -> 403
	adminUC.AddRealmAdmin("ra-del@example.com", "realm-admin-strong-password-1", rl.ID)
	raLogin, _ := adminUC.Authenticate(ctx, "ra-del@example.com", "realm-admin-strong-password-1", "", "")
	raCookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: raLogin.RawSessionToken}

	recForbidden := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", raCookie, raLogin.RawCSRFToken, `"4"`)
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for realm_admin deleting realm, got %d", recForbidden.Code)
	}

	// 7. Clear dependencies -> DELETE succeeds (204) and GET returns 404
	realmUC.mu.Lock()
	realmUC.usersCount[rl.ID] = 0
	realmUC.clientsCount[rl.ID] = 0
	realmUC.mu.Unlock()

	recDel := doReq(http.MethodDelete, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, loginRes.RawCSRFToken, `"4"`)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting empty disabled realm, got %d: %s", recDel.Code, recDel.Body.String())
	}
	recGet := doReq(http.MethodGet, "/api/v1/admin/realms/"+rl.ID.String(), "", cookie, "", "")
	if recGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after realm deletion, got %d", recGet.Code)
	}
}

func TestAdminLoginRateLimitAnswers429WithTheRealClientIP(t *testing.T) {
	adminUC := newFakeAdminUseCase()
	handler := NewHandler(Deps{
		Admin:          adminUC,
		Realm:          newFakeRealmUseCase(),
		Audit:          newFakeAuditUseCase(),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	login := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(`{"email":"a@example.com","password":"x"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "10.0.0.2:443"
		req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.50")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	login()
	if adminUC.lastLoginIP != "203.0.113.50" {
		t.Fatalf("expected the proxy-appended client IP, got %q", adminUC.lastLoginIP)
	}
	adminUC.loginRateLimited = true
	rec := login()
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "rate_limited") {
		t.Fatalf("expected 429 rate_limited, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestAdminLoginRefusesCrossSiteRequests(t *testing.T) {
	adminUC := newFakeAdminUseCase()
	handler := NewHandler(Deps{Admin: adminUC, Realm: newFakeRealmUseCase(), Audit: newFakeAuditUseCase()})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	for name, headers := range map[string]map[string]string{
		"simple text/plain request": {"Content-Type": "text/plain"},
		"form post":                 {"Content-Type": "application/x-www-form-urlencoded"},
		"cross-site JSON":           {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(`{"email":"a@example.com","password":"x"}`))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("%s: expected 415 without a session cookie, got %d", name, rec.Code)
		}
	}
}

func TestAdminMFAEndpointsEnrollConfirmAndDisable(t *testing.T) {
	ctx := context.Background()
	_, adminUC, _, mux := setupAdminHandlerTest(t)
	const pw = "global-admin-strong-password-1"
	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", pw)
	login, _ := adminUC.Authenticate(ctx, "global@example.com", pw, "", "")
	cookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: login.RawSessionToken}
	do := func(method, path, body string, csrf bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.AddCookie(cookie)
		if csrf {
			req.Header.Set("X-CSRF-Token", login.RawCSRFToken)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if rec := do(http.MethodPost, "/api/v1/admin/auth/mfa/enroll", `{"password":"`+pw+`"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("enroll without CSRF: %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/v1/admin/auth/mfa/enroll", `{"password":"wrong"}`, true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_password") {
		t.Fatalf("a wrong password must be 400 invalid_password (a 401 would end the SPA session): %d %s", rec.Code, rec.Body.String())
	}
	rec := do(http.MethodPost, "/api/v1/admin/auth/mfa/enroll", `{"password":"`+pw+`"}`, true)
	var enrollment inbound.AdminMFAEnrollment
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &enrollment) != nil || enrollment.Secret == "" || enrollment.ProvisioningURI == "" {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the enrollment secret must not be cached")
	}
	if rec := do(http.MethodGet, "/api/v1/admin/auth/mfa/qr", "", false); rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("qr: %d %v", rec.Code, rec.Header())
	}
	if rec := do(http.MethodPost, "/api/v1/admin/auth/mfa/confirm", `{"code":"000000"}`, true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_mfa_code") {
		t.Fatalf("wrong confirm code: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/v1/admin/auth/mfa/confirm", `{"code":"123456"}`, true); rec.Code != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/v1/admin/auth/mfa", "", false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("status after confirm: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/v1/admin/auth/mfa/disable", `{"password":"`+pw+`","code":"123456"}`, true); rec.Code != http.StatusNoContent {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAdminLoginAndLogoutCSRFCookieLifecycle(t *testing.T) {
	ctx := context.Background()
	_, adminUC, _, mux := setupAdminHandlerTest(t)
	const pw = "global-admin-strong-password-1"
	if _, err := adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", pw); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(`{"email":"global@example.com","password":"`+pw+`"}`))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	mux.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login status = %d: %s", recLogin.Code, recLogin.Body.String())
	}

	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(recLogin.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}

	var sessCookie, csrfCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		switch c.Name {
		case sessioncookie.AdminSessionCookieName:
			sessCookie = c
		case sessioncookie.AdminCSRFCookieName:
			csrfCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.Path != "/api/v1/admin" || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected session cookie: %+v", sessCookie)
	}
	if csrfCookie == nil || csrfCookie.HttpOnly || csrfCookie.Path != "/admin" || csrfCookie.SameSite != http.SameSiteStrictMode || csrfCookie.Value != loginResp.CSRFToken {
		t.Fatalf("unexpected csrf cookie: %+v", csrfCookie)
	}

	// Logout without CSRF header must be rejected
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/logout", nil)
	reqNoCSRF.AddCookie(sessCookie)
	recNoCSRF := httptest.NewRecorder()
	mux.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d, want 403", recNoCSRF.Code)
	}

	// Logout using token from CSRF cookie revokes session and clears both cookies
	reqLogout := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/logout", nil)
	reqLogout.AddCookie(sessCookie)
	reqLogout.Header.Set("X-CSRF-Token", csrfCookie.Value)
	recLogout := httptest.NewRecorder()
	mux.ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d: %s", recLogout.Code, recLogout.Body.String())
	}

	var clearedSess, clearedCSRF bool
	for _, c := range recLogout.Result().Cookies() {
		if c.Name == sessioncookie.AdminSessionCookieName && c.MaxAge < 0 && c.Path == "/api/v1/admin" {
			clearedSess = true
		}
		if c.Name == sessioncookie.AdminCSRFCookieName && c.MaxAge < 0 && c.Path == "/admin" {
			clearedCSRF = true
		}
	}
	if !clearedSess || !clearedCSRF {
		t.Fatalf("expected both session and csrf cookies cleared on logout: sess=%v csrf=%v", clearedSess, clearedCSRF)
	}
}

type failingAdminLimiter struct{}

func (failingAdminLimiter) Allow(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	return outbound.RateLimitDecision{}, outbound.ErrRateLimitUnavailable
}

func (failingAdminLimiter) Refund(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) error {
	return nil
}

func TestAdminHandlerRateLimitingAnd503(t *testing.T) {
	ctx := context.Background()
	adminUC := newFakeAdminUseCase()
	realmUC := newFakeRealmUseCase()
	auditUC := newFakeAuditUseCase()

	cat := ratelimit.DefaultCatalog()
	cat.Policies[outbound.PolicyAdminAPIRead] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimAdmin: {Rate: rate.Limit(1.0 / 60.0), Burst: 2},
		},
	}
	cat.Policies[outbound.PolicyAdminUnauth] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPPrefix: {Rate: rate.Limit(1.0 / 60.0), Burst: 2},
		},
	}
	rl, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Deps{Admin: adminUC, Realm: realmUC, Audit: auditUC, RateLimiter: rl})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "admin-a@example.com", "strong-admin-password-a1")
	adminUC.AddRealmAdmin("admin-b@example.com", "strong-admin-password-b1", uuid.NewV7())

	loginCookie := func(email, pass string) *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/auth/login", bytes.NewBufferString(`{"email":"`+email+`","password":"`+pass+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.50:40000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s = %d", email, rec.Code)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessioncookie.AdminSessionCookieName {
				return c
			}
		}
		t.Fatalf("missing session cookie for %s", email)
		return nil
	}
	cookieA := loginCookie("admin-a@example.com", "strong-admin-password-a1")
	cookieB := loginCookie("admin-b@example.com", "strong-admin-password-b1")

	// 1. Admin A exhausts admin.api.read (burst=2) -> 3rd gets 429 + dynamic Retry-After.
	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
		req.RemoteAddr = "198.51.100.50:40001"
		req.AddCookie(cookieA)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin A read %d = %d, want 200", i+1, rec.Code)
		}
	}
	reqBlocked := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
	reqBlocked.RemoteAddr = "198.51.100.50:40002"
	reqBlocked.AddCookie(cookieA)
	recBlocked := httptest.NewRecorder()
	mux.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("admin A 3rd read = %d, want 429", recBlocked.Code)
	}
	if recBlocked.Header().Get("Retry-After") == "" {
		t.Fatal("admin A 429 missing Retry-After header")
	}

	// 2. Admin B on the exact SAME IP is unaffected (per admin_id isolation).
	reqB := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
	reqB.RemoteAddr = "198.51.100.50:40003"
	reqB.AddCookie(cookieB)
	recB := httptest.NewRecorder()
	mux.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("admin B on same IP = %d, want 200", recB.Code)
	}

	// 3. Unauthenticated probes trigger PolicyAdminUnauth -> 429 after burst=2.
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
		req.RemoteAddr = "203.0.113.77:50000"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth probe = %d, want 401", rec.Code)
		}
	}
	reqUnauth3 := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
	reqUnauth3.RemoteAddr = "203.0.113.77:50001"
	recUnauth3 := httptest.NewRecorder()
	mux.ServeHTTP(recUnauth3, reqUnauth3)
	if recUnauth3.Code != http.StatusTooManyRequests || recUnauth3.Header().Get("Retry-After") == "" {
		t.Fatalf("unauth 3rd probe = %d Retry-After=%q, want 429 + Retry-After", recUnauth3.Code, recUnauth3.Header().Get("Retry-After"))
	}

	// 4. Infrastructure failure (ErrRateLimitUnavailable) returns 503 Service Unavailable, never 429.
	hFail := NewHandler(Deps{Admin: adminUC, Realm: realmUC, Audit: auditUC, RateLimiter: failingAdminLimiter{}})
	muxFail := http.NewServeMux()
	hFail.RegisterRoutes(muxFail)
	req503 := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
	req503.AddCookie(cookieA)
	rec503 := httptest.NewRecorder()
	muxFail.ServeHTTP(rec503, req503)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("store failure = %d, want 503 Service Unavailable", rec503.Code)
	}
}
