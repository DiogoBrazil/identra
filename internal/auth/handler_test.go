package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type mapRealmReader map[string]realm.Realm

func (m mapRealmReader) GetBySlug(_ context.Context, slug string) (realm.Realm, error) {
	rl, ok := m[slug]
	if !ok {
		return realm.Realm{}, errors.New("not found")
	}
	return rl, nil
}

func TestSSRAuthHandlersCSRFRealmCookiesCSPAndAntiEnumeration(t *testing.T) {
	authSvc, idSvc, _, _, rlA := setupAuthTestService(t, true)
	rlB := realm.Realm{
		ID:          uuid.New(),
		Slug:        "beta",
		DisplayName: "Beta Corp",
		Status:      realm.StatusActive,
		Settings:    realm.DefaultSettings(),
	}

	h, err := NewHandler(authSvc, idSvc, mapRealmReader{
		rlA.Slug: rlA,
		rlB.Slug: rlB,
	}, true, nil)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. GET /realms/acme/login renders SSR with strict CSP script-src 'none' and realm-scoped CSRF cookie
	recGet := httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil)
	wGet := httptest.NewRecorder()
	mux.ServeHTTP(wGet, recGet)
	if wGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET login, got %d: %s", wGet.Code, wGet.Body.String())
	}
	csp := wGet.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'none'") {
		t.Fatalf("expected strict CSP with script-src 'none', got %q", csp)
	}
	var csrfCookie *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == AuthCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || csrfCookie.Path != "/realms/acme" || !csrfCookie.HttpOnly || !csrfCookie.Secure {
		t.Fatalf("expected realm-scoped HttpOnly Secure CSRF cookie, got %+v", csrfCookie)
	}

	// 2. GET /realms/acme/register renders dynamic fields from realm schema
	wRegGet := httptest.NewRecorder()
	mux.ServeHTTP(wRegGet, httptest.NewRequest(http.MethodGet, "/realms/acme/register", nil))
	if wRegGet.Code != http.StatusOK || !strings.Contains(wRegGet.Body.String(), `name="attr_email"`) {
		t.Fatalf("expected dynamic attr_email field on register page, status=%d", wRegGet.Code)
	}

	// 3. GET /realms/beta/register returns 403 when self-registration is disabled
	wBetaReg := httptest.NewRecorder()
	mux.ServeHTTP(wBetaReg, httptest.NewRequest(http.MethodGet, "/realms/beta/register", nil))
	if wBetaReg.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when self-registration disabled in realm beta, got %d", wBetaReg.Code)
	}

	// 4. POST /realms/acme/register without CSRF rejected with 403
	formNoCSRF := url.Values{
		"attr_name":  {"Bob"},
		"attr_email": {"bob@example.com"},
		"password":   {"bob-strong-password-15"},
	}
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "/realms/acme/register", strings.NewReader(formNoCSRF.Encode()))
	reqNoCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wNoCSRF := httptest.NewRecorder()
	mux.ServeHTTP(wNoCSRF, reqNoCSRF)
	if wNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", wNoCSRF.Code)
	}

	// 5. Valid POST /realms/acme/register sets realm-isolated SSO cookie (Path=/realms/acme)
	formValid := url.Values{
		"_csrf":      {csrfCookie.Value},
		"attr_name":  {"Bob"},
		"attr_email": {"bob@example.com"},
		"password":   {"bob-strong-password-15"},
	}
	reqReg := httptest.NewRequest(http.MethodPost, "/realms/acme/register", strings.NewReader(formValid.Encode()))
	reqReg.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqReg.AddCookie(csrfCookie)
	wReg := httptest.NewRecorder()
	mux.ServeHTTP(wReg, reqReg)
	if wReg.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect to account after register, got %d: %s", wReg.Code, wReg.Body.String())
	}
	var ssoCookie, newCSRFCookie *http.Cookie
	for _, c := range wReg.Result().Cookies() {
		switch c.Name {
		case UserSessionCookieName:
			ssoCookie = c
		case AuthCSRFCookieName:
			newCSRFCookie = c
		}
	}
	if ssoCookie == nil || ssoCookie.Path != "/realms/acme" || !ssoCookie.HttpOnly || !ssoCookie.Secure {
		t.Fatalf("expected isolated SSO cookie Path=/realms/acme, got %+v", ssoCookie)
	}

	// 6. Anti-enumeration on duplicate registration: returns generic error without revealing email exists
	wDup := httptest.NewRecorder()
	reqDup := httptest.NewRequest(http.MethodPost, "/realms/acme/register", strings.NewReader(formValid.Encode()))
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDup.AddCookie(csrfCookie)
	mux.ServeHTTP(wDup, reqDup)
	if wDup.Code != http.StatusBadRequest || strings.Contains(strings.ToLower(wDup.Body.String()), "already exists") {
		t.Fatalf("duplicate public registration leaked existence, status=%d body=%s", wDup.Code, wDup.Body.String())
	}

	// 7. Anti-enumeration on login: unknown user vs wrong password produce identical response body & status
	loginAttempt := func(id, pw string) *httptest.ResponseRecorder {
		f := url.Values{
			"_csrf":      {csrfCookie.Value},
			"identifier": {id},
			"password":   {pw},
		}
		req := httptest.NewRequest(http.MethodPost, "/realms/acme/login", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	wUnknown := loginAttempt("unknown@example.com", "wrong-password-15")
	wWrongPW := loginAttempt("bob@example.com", "wrong-password-15")
	normUnknown := strings.ReplaceAll(wUnknown.Body.String(), "unknown@example.com", "ID")
	normWrongPW := strings.ReplaceAll(wWrongPW.Body.String(), "bob@example.com", "ID")
	if wUnknown.Code != http.StatusUnauthorized || wWrongPW.Code != http.StatusUnauthorized || normUnknown != normWrongPW {
		t.Fatalf("login anti-enumeration failed: unknown=(%d) wrongpw=(%d)", wUnknown.Code, wWrongPW.Code)
	}

	// 8. Authenticated profile update preserves non-editable email even if attacker posts attr_email
	profileForm := url.Values{
		"_csrf":      {newCSRFCookie.Value},
		"version":    {"1"},
		"attr_name":  {"Bob Updated"},
		"attr_email": {"hacked@example.com"},
	}
	reqProf := httptest.NewRequest(http.MethodPost, "/realms/acme/account/profile", strings.NewReader(profileForm.Encode()))
	reqProf.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqProf.AddCookie(ssoCookie)
	reqProf.AddCookie(newCSRFCookie)
	wProf := httptest.NewRecorder()
	mux.ServeHTTP(wProf, reqProf)
	if wProf.Code != http.StatusOK {
		t.Fatalf("expected 200 on profile update, got %d: %s", wProf.Code, wProf.Body.String())
	}
	u, err := idSvc.LookupByLoginIdentifier(context.Background(), rlA.ID, "bob@example.com")
	if err != nil || u.Attributes["name"] != "Bob Updated" || u.Attributes["email"] != "bob@example.com" {
		t.Fatalf("unexpected user profile after update: %+v err=%v", u, err)
	}
	_ = identity.ErrUserNotFound
}
