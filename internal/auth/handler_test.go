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
	verify, notifier := enableVerification(authSvc, &rlA)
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
	h.SetVerificationService(verify)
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
	if strings.Contains(wRegGet.Body.String(), `name="password"`) {
		t.Fatal("register page must not ask for a password: it is chosen through the e-mail link")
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

	// 5. Valid POST /realms/acme/register opens no session: it e-mails the verification link.
	formValid := url.Values{
		"_csrf":      {csrfCookie.Value},
		"attr_name":  {"Bob"},
		"attr_email": {"bob@example.com"},
	}
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	wReg := post("/realms/acme/register", formValid)
	if wReg.Code != http.StatusOK || !strings.Contains(wReg.Body.String(), "24") {
		t.Fatalf("expected the check-your-e-mail page after register, got %d: %s", wReg.Code, wReg.Body.String())
	}
	for _, c := range wReg.Result().Cookies() {
		if c.Name == UserSessionCookieName {
			t.Fatal("registration must not open a session before the e-mail is verified")
		}
	}

	// 5b. The link shows the password form; mismatched passwords are rejected; then it verifies.
	token := notifier.lastToken(t)
	wVerifyPage := httptest.NewRecorder()
	mux.ServeHTTP(wVerifyPage, httptest.NewRequest(http.MethodGet, "/realms/acme/verify-email?token="+url.QueryEscape(token), nil))
	if wVerifyPage.Code != http.StatusOK || !strings.Contains(wVerifyPage.Body.String(), `name="confirm_password"`) {
		t.Fatalf("expected set-password form on verification link, got %d", wVerifyPage.Code)
	}
	if w := post("/realms/acme/verify-email", url.Values{"_csrf": {csrfCookie.Value}, "token": {token}, "new_password": {"bob-strong-password-15"}, "confirm_password": {"other-password-15"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on password mismatch, got %d", w.Code)
	}
	if w := post("/realms/acme/verify-email", url.Values{"_csrf": {csrfCookie.Value}, "token": {token}, "new_password": {"bob-strong-password-15"}, "confirm_password": {"bob-strong-password-15"}}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "alert-success") {
		t.Fatalf("expected login page with success after verification, got %d", w.Code)
	}
	wBadLink := httptest.NewRecorder()
	mux.ServeHTTP(wBadLink, httptest.NewRequest(http.MethodGet, "/realms/acme/verify-email?token="+url.QueryEscape(token), nil))
	if wBadLink.Code != http.StatusBadRequest {
		t.Fatalf("a used verification link must be rejected, got %d", wBadLink.Code)
	}

	wLogin := post("/realms/acme/login", url.Values{"_csrf": {csrfCookie.Value}, "identifier": {"bob@example.com"}, "password": {"bob-strong-password-15"}})
	if wLogin.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 after login of verified user, got %d: %s", wLogin.Code, wLogin.Body.String())
	}
	var ssoCookie, newCSRFCookie *http.Cookie
	for _, c := range wLogin.Result().Cookies() {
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

func TestLoginOfUnverifiedUserOffersResend(t *testing.T) {
	authSvc, idSvc, _, _, rl := setupAuthTestService(t, false)
	verify, notifier := enableVerification(authSvc, &rl)
	h, err := NewHandler(authSvc, idSvc, mapRealmReader{rl.Slug: rl}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.SetVerificationService(verify)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	if _, err := idSvc.CreateUser(context.Background(), rl.ID, "administrator", nil, map[string]any{"name": "Rui", "email": "rui@example.com"}, "rui-strong-password-15"); err != nil {
		t.Fatal(err)
	}

	wGet := httptest.NewRecorder()
	mux.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil))
	var csrf *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == AuthCSRFCookieName {
			csrf = c
		}
	}
	login := url.Values{"_csrf": {csrf.Value}, "identifier": {"rui@example.com"}, "password": {"rui-strong-password-15"}}
	req := httptest.NewRequest(http.MethodPost, "/realms/acme/login", strings.NewReader(login.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrf)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "/verify-email/resend") {
		t.Fatalf("expected 403 with resend form for unverified user, got %d", w.Code)
	}
	var challenge *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == MFAChallengeCookieName {
			challenge = c
		}
	}
	if challenge == nil {
		t.Fatal("expected signed resend cookie")
	}

	resend := httptest.NewRequest(http.MethodPost, "/realms/acme/verify-email/resend", strings.NewReader(url.Values{"_csrf": {csrf.Value}}.Encode()))
	resend.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resend.AddCookie(csrf)
	resend.AddCookie(challenge)
	wResend := httptest.NewRecorder()
	mux.ServeHTTP(wResend, resend)
	if wResend.Code != http.StatusOK || len(notifier.links) != 1 || notifier.recipients[0] != "rui@example.com" {
		t.Fatalf("expected one verification e-mail after resend, got %d %+v", wResend.Code, notifier.recipients)
	}
}
