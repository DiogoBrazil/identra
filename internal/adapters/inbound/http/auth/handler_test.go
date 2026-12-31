package authhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func TestSSRAuthHandlersCSRFRealmCookiesCSPAndAntiEnumeration(t *testing.T) {
	env := newTestEnv(true)
	rlA := env.realm
	env.enableVerification(&rlA)
	rlB := realmentity.Realm{
		ID:          uuid.NewV7(),
		Slug:        "beta",
		DisplayName: "Beta Corp",
		Status:      realmentity.StatusActive,
		Settings:    realmentity.DefaultSettings(),
	}

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rlA.Slug: rlA, rlB.Slug: rlB},
		Verification: env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. GET /realms/acme/login renders SSR with strict CSP script-src 'self' (no unsafe-inline) and realm-scoped CSRF cookie
	recGet := httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil)
	wGet := httptest.NewRecorder()
	mux.ServeHTTP(wGet, recGet)
	if wGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET login, got %d: %s", wGet.Code, wGet.Body.String())
	}
	csp := wGet.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("expected strict CSP with script-src 'self' and no unsafe directives, got %q", csp)
	}
	loginBody := wGet.Body.String()
	if !strings.Contains(loginBody, `/realms/acme/static/auth.js`) || !strings.Contains(loginBody, `data-loading-text=`) {
		t.Fatalf("expected login page to include auth.js loader script and data-loading-text attributes")
	}
	if !strings.Contains(loginBody, `<meta name="color-scheme" content="light dark">`) || !strings.Contains(loginBody, `/realms/acme/static/theme-init.js`) {
		t.Fatalf("expected login page to declare light dark color-scheme and load theme-init.js")
	}
	wJS := httptest.NewRecorder()
	mux.ServeHTTP(wJS, httptest.NewRequest(http.MethodGet, "/realms/acme/static/auth.js", nil))
	if wJS.Code != http.StatusOK || !strings.Contains(wJS.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("expected 200 text/javascript for auth.js, got %d (%q)", wJS.Code, wJS.Header().Get("Content-Type"))
	}
	wThemeInit := httptest.NewRecorder()
	mux.ServeHTTP(wThemeInit, httptest.NewRequest(http.MethodGet, "/realms/acme/static/theme-init.js", nil))
	if wThemeInit.Code != http.StatusOK || !strings.Contains(wThemeInit.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("expected 200 text/javascript for theme-init.js, got %d (%q)", wThemeInit.Code, wThemeInit.Header().Get("Content-Type"))
	}
	var csrfCookie *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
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
		if c.Name == sessioncookie.UserSessionCookieName {
			t.Fatal("registration must not open a session before the e-mail is verified")
		}
	}

	// 5b. The link shows the password form; mismatched passwords are rejected; then it verifies.
	token := env.lastVerifyToken(t)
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
		case sessioncookie.UserSessionCookieName:
			ssoCookie = c
		case sessioncookie.AuthCSRFCookieName:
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
	u, err := env.LookupByLoginIdentifier(context.Background(), rlA.ID, "bob@example.com")
	if err != nil || u.Attributes["name"] != "Bob Updated" || u.Attributes["email"] != "bob@example.com" {
		t.Fatalf("unexpected user profile after update: %+v err=%v", u, err)
	}
	_ = identityentity.ErrUserNotFound
}

func TestLoginOfUnverifiedUserOffersResend(t *testing.T) {
	env := newTestEnv(false)
	rl := env.realm
	env.enableVerification(&rl)
	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Verification: env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	if _, err := env.CreateUser(context.Background(), rl.ID, "administrator", nil, map[string]any{"name": "Rui", "email": "rui@example.com"}, "rui-strong-password-15"); err != nil {
		t.Fatal(err)
	}

	wGet := httptest.NewRecorder()
	mux.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil))
	var csrf *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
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
		if c.Name == sessioncookie.MFAChallengeCookieName {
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
	if wResend.Code != http.StatusOK || len(env.verifyLinks) != 1 || env.verifyRecips[0] != "rui@example.com" {
		t.Fatalf("expected one verification e-mail after resend, got %d %+v", wResend.Code, env.verifyRecips)
	}
}

func TestOIDCLoginAndConsentFlow(t *testing.T) {
	env := newTestEnv(false)
	rl := env.realm
	flowStore := &fakeAuthFlowStore{
		requests: map[string]oidcentity.PendingAuthRequest{
			"req-consent": {
				ID:             "req-consent",
				ClientRefID:    uuid.NewV7(),
				ClientID:       "client-1",
				ClientName:     "Demo App",
				RedirectURI:    "https://app.example.test/cb",
				State:          "st-1",
				Scopes:         []string{"openid", "profile"},
				RequireConsent: true,
				CreatedAt:      time.Now().UTC(),
			},
			"req-none": {
				ID:          "req-none",
				ClientRefID: uuid.NewV7(),
				ClientID:    "client-1",
				ClientName:  "Demo App",
				RedirectURI: "https://app.example.test/cb",
				State:       "st-none",
				Scopes:      []string{"openid"},
				Prompt:      []string{"none"},
				CreatedAt:   time.Now().UTC(),
			},
		},
	}

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		FlowStore:    flowStore,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// Unauthenticated prompt=none redirects to client redirect_uri with login_required
	wNone := httptest.NewRecorder()
	mux.ServeHTTP(wNone, httptest.NewRequest(http.MethodGet, "/realms/acme/oidc/login?authRequestID=req-none", nil))
	if wNone.Code != http.StatusFound || !strings.Contains(wNone.Header().Get("Location"), "error=login_required") {
		t.Fatalf("expected 302 login_required, got %d (%q)", wNone.Code, wNone.Header().Get("Location"))
	}

	// Authenticated user with RequireConsent redirects to /consent
	reg := env.seedUserSession(t, rl, map[string]any{"name": "Lia", "email": "lia@example.com"}, "lia-strong-password-15")
	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	reqOIDC := httptest.NewRequest(http.MethodGet, "/realms/acme/oidc/login?authRequestID=req-consent", nil)
	reqOIDC.AddCookie(ssoCookie)
	wOIDC := httptest.NewRecorder()
	mux.ServeHTTP(wOIDC, reqOIDC)
	if wOIDC.Code != http.StatusSeeOther || wOIDC.Header().Get("Location") != "/realms/acme/consent?authRequestID=req-consent" {
		t.Fatalf("expected 303 -> /consent, got %d (%q)", wOIDC.Code, wOIDC.Header().Get("Location"))
	}

	// Pages of an authorization allow the RP origin in form-action: browsers apply it to the
	// redirect chain that follows the POST (login → /oidc/login → /authorize/callback → redirect_uri).
	formAction := func(w *httptest.ResponseRecorder) string {
		csp := w.Header().Get("Content-Security-Policy")
		_, fa, _ := strings.Cut(csp, "form-action ")
		return fa
	}
	for _, tc := range []struct{ path, want string }{
		{"/realms/acme/login?authRequestID=req-consent", "'self' https://app.example.test"},
		{"/realms/acme/login?auth_request_id=req-consent", "'self' https://app.example.test"},
		{"/realms/acme/login", "'self'"},
		{"/realms/acme/login?authRequestID=01a26688-3739-7292-b745-d1b7150b8f4f", "'self'"},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != http.StatusOK || formAction(w) != tc.want {
			t.Fatalf("GET %s: status %d, form-action %q, want %q", tc.path, w.Code, formAction(w), tc.want)
		}
	}

	// GET /consent renders client name and scopes
	reqConsPage := httptest.NewRequest(http.MethodGet, "/realms/acme/consent?authRequestID=req-consent", nil)
	reqConsPage.AddCookie(ssoCookie)
	reqConsPage.AddCookie(csrfCookie)
	wConsPage := httptest.NewRecorder()
	mux.ServeHTTP(wConsPage, reqConsPage)
	if wConsPage.Code != http.StatusOK || !strings.Contains(wConsPage.Body.String(), "Demo App") {
		t.Fatalf("expected 200 consent page with Demo App, got %d", wConsPage.Code)
	}
	if got := formAction(wConsPage); got != "'self' https://app.example.test" {
		t.Fatalf("consent page form-action %q", got)
	}

	// POST /consent allow completes auth request and redirects to authorize callback
	reqAllow := httptest.NewRequest(http.MethodPost, "/realms/acme/consent", strings.NewReader(url.Values{
		"_csrf":           {reg.RawCSRFToken},
		"auth_request_id": {"req-consent"},
		"decision":        {"allow"},
	}.Encode()))
	reqAllow.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAllow.AddCookie(ssoCookie)
	reqAllow.AddCookie(csrfCookie)
	wAllow := httptest.NewRecorder()
	mux.ServeHTTP(wAllow, reqAllow)
	if wAllow.Code != http.StatusSeeOther || wAllow.Header().Get("Location") != "/realms/acme/authorize/callback?id=req-consent" {
		t.Fatalf("expected 303 -> authorize/callback, got %d (%q)", wAllow.Code, wAllow.Header().Get("Location"))
	}
	req := flowStore.requests["req-consent"]
	req.Authenticated = true
	req.Consented = true
	req.UserSessionID = reg.Session.ID
	req.UserID = reg.User.ID
	flowStore.requests[req.ID] = req
	repeat := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, reqOIDC)
		if w.Code != status {
			t.Fatalf("repeat login: %d want %d", w.Code, status)
		}
		form := url.Values{"_csrf": {reg.RawCSRFToken}, "auth_request_id": {req.ID}, "decision": {"allow"}}
		post := httptest.NewRequest("POST", "/realms/acme/consent", strings.NewReader(form.Encode()))
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.AddCookie(ssoCookie)
		post.AddCookie(csrfCookie)
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, post)
		if w.Code != status {
			t.Fatalf("repeat consent: %d want %d", w.Code, status)
		}
	}
	repeat(303)
	req.CodeIssued = true
	flowStore.requests[req.ID] = req
	repeat(400)
	req.CodeIssued = false
	req.UserSessionID = uuid.NewV7()
	flowStore.requests[req.ID] = req
	repeat(400)
	if flowStore.completedID != "req-consent" || !flowStore.savedCons {
		t.Fatalf("expected CompleteAuthRequest with saveConsent=true, got id=%q saved=%v", flowStore.completedID, flowStore.savedCons)
	}
}

func TestTrustedProxyClientIPResolution(t *testing.T) {
	prefix := netip.MustParsePrefix("10.0.0.0/8")
	h, err := NewHandler(Deps{
		TrustedProxies: []netip.Prefix{prefix},
	})
	if err != nil {
		t.Fatal(err)
	}

	reqTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqTrusted.RemoteAddr = "10.1.2.3:12345"
	reqTrusted.Header.Set("X-Forwarded-For", "203.0.113.9, 10.1.2.3")
	if got := h.clientIP(reqTrusted); got != "203.0.113.9" {
		t.Fatalf("expected XFF IP from trusted proxy, got %q", got)
	}

	reqUntrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUntrusted.RemoteAddr = "198.51.100.7:54321"
	reqUntrusted.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := h.clientIP(reqUntrusted); got != "198.51.100.7" {
		t.Fatalf("expected RemoteAddr from untrusted proxy, got %q", got)
	}
}

func TestProfileFormPatch(t *testing.T) {
	def := identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "hidden", Type: identityentity.TypeBoolean, EditableByUser: true},
		{Name: "news", Type: identityentity.TypeBoolean, EditableByUser: true, VisibleToUser: true},
		{Name: "nickname", Type: identityentity.TypeString, EditableByUser: true, VisibleToUser: true},
		{Name: "name", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
		{Name: "fixed", Type: identityentity.TypeString, VisibleToUser: true},
	}}
	parse := func(body string) (map[string]any, error) {
		r := httptest.NewRequest("POST", "/?attr_news=true", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return parseSchemaFormAttributes(def, r, true)
	}
	patch, err := parse("attr_nickname=&attr_hidden=true&attr_fixed=edited")
	if v, ok := patch["nickname"]; err != nil || len(patch) != 2 || !ok || v != nil || patch["news"] != false {
		t.Fatalf("patch=%v error=%v", patch, err)
	}
	patch, err = parse("attr_news=true&attr_name=Alice")
	if err != nil || len(patch) != 2 || patch["name"] != "Alice" || patch["news"] != true {
		t.Fatalf("patch=%v error=%v", patch, err)
	}
	if _, err = parse("attr_name=+"); err == nil {
		t.Fatal("blank required value accepted")
	}
}
