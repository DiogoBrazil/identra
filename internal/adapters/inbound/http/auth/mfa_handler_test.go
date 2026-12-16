package authhttp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func TestMFASSRFlowsAccountPortalThemeAndFriendlyFallbacks(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(true)
	rlOpt := env.realm
	fixedNow := time.Now().UTC().Truncate(30 * time.Second)
	env.now = func() time.Time { return fixedNow }

	// Custom theme + valid 1x1 PNG logo on rlOpt
	rlOpt.Theme = realmentity.Theme{
		PrimaryColor:  "#0d5c63",
		DefaultLocale: "pt-BR",
	}
	logos := newLogoReader(&rlOpt, minimalValidPNG)

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rlOpt.Slug: rlOpt},
		Logos:        logos,
		MFA:          env,
		MFACookieKey: []byte("0123456789abcdef0123456789abcdef"),
		CookieSecure: true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. Root /realms/acme redirects to /realms/acme/login when unauthenticated
	wRoot := httptest.NewRecorder()
	mux.ServeHTTP(wRoot, httptest.NewRequest(http.MethodGet, "/realms/acme", nil))
	if wRoot.Code != http.StatusSeeOther || wRoot.Header().Get("Location") != "/realms/acme/login" {
		t.Fatalf("expected 303 -> /realms/acme/login, got %d (%q)", wRoot.Code, wRoot.Header().Get("Location"))
	}
	if !IsAuthUIPath("/realms/acme") || !IsAuthUIPath("/realms/acme/mfa/setup") {
		t.Fatal("IsAuthUIPath must match realm root and mfa routes")
	}

	// 2. Strict CSP without 'unsafe-inline' or 'data:', plus external theme.css & logo endpoints
	wLogin := httptest.NewRecorder()
	mux.ServeHTTP(wLogin, httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil))
	csp := wLogin.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "data:") || !strings.Contains(csp, "style-src 'self'") {
		t.Fatalf("unexpected relaxed CSP: %q", csp)
	}
	if !strings.Contains(wLogin.Body.String(), "/realms/acme/static/theme.css") || !strings.Contains(wLogin.Body.String(), "/realms/acme/static/logo") {
		t.Fatal("expected external theme.css and logo URLs in layout")
	}
	wTheme := httptest.NewRecorder()
	mux.ServeHTTP(wTheme, httptest.NewRequest(http.MethodGet, "/realms/acme/static/theme.css", nil))
	if wTheme.Code != http.StatusOK || !strings.Contains(wTheme.Body.String(), "#0d5c63") {
		t.Fatalf("expected custom CSS theme, got %d: %s", wTheme.Code, wTheme.Body.String())
	}
	wLogo := httptest.NewRecorder()
	mux.ServeHTTP(wLogo, httptest.NewRequest(http.MethodGet, "/realms/acme/static/logo?v="+rlOpt.Logo.SHA256, nil))
	if wLogo.Code != http.StatusOK || wLogo.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("expected image/png logo, got %d (%q)", wLogo.Code, wLogo.Header().Get("Content-Type"))
	}

	// 3. Friendly HTML page on /forgot-password even when disabled (preserves 404 status)
	wForgot := httptest.NewRecorder()
	mux.ServeHTTP(wForgot, httptest.NewRequest(http.MethodGet, "/realms/acme/forgot-password", nil))
	if wForgot.Code != http.StatusNotFound || !strings.Contains(wForgot.Body.String(), "/realms/acme/login") {
		t.Fatalf("expected styled HTML friendly page on disabled forgot-password, got %d", wForgot.Code)
	}

	// 4. Register user and exercise Account Portal self-service TOTP enroll/QR/confirm & password mismatch
	reg := env.seedUserSession(t, rlOpt, map[string]any{"name": "Carol Silva", "email": "carol@example.com"}, "carol-strong-password-15")
	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	// Authenticated root redirects to /account
	reqAuthRoot := httptest.NewRequest(http.MethodGet, "/realms/acme/", nil)
	reqAuthRoot.AddCookie(ssoCookie)
	wAuthRoot := httptest.NewRecorder()
	mux.ServeHTTP(wAuthRoot, reqAuthRoot)
	if wAuthRoot.Code != http.StatusSeeOther || wAuthRoot.Header().Get("Location") != "/realms/acme/account" {
		t.Fatalf("expected 303 -> /account, got %d (%q)", wAuthRoot.Code, wAuthRoot.Header().Get("Location"))
	}

	// Account page renders portal nav and user hero
	reqAcc := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=mfa", nil)
	reqAcc.AddCookie(ssoCookie)
	reqAcc.AddCookie(csrfCookie)
	wAcc := httptest.NewRecorder()
	mux.ServeHTTP(wAcc, reqAcc)
	if wAcc.Code != http.StatusOK || !strings.Contains(wAcc.Body.String(), "Carol Silva") || !strings.Contains(wAcc.Body.String(), "portal-nav") {
		t.Fatalf("expected redesigned Account Portal, got %d", wAcc.Code)
	}

	// Password mismatch returns 200 on security tab with error
	reqPW := httptest.NewRequest(http.MethodPost, "/realms/acme/account/password", strings.NewReader(url.Values{
		"_csrf":            {reg.RawCSRFToken},
		"current_password": {"carol-strong-password-15"},
		"new_password":     {"new-strong-password-15"},
		"confirm_password": {"different-password-15"},
	}.Encode()))
	reqPW.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPW.AddCookie(ssoCookie)
	reqPW.AddCookie(csrfCookie)
	wPW := httptest.NewRecorder()
	mux.ServeHTTP(wPW, reqPW)
	if wPW.Code != http.StatusOK || !strings.Contains(wPW.Body.String(), "alert-error") {
		t.Fatalf("expected error alert on password confirmation mismatch, got %d", wPW.Code)
	}

	// Enroll TOTP from account portal (first enrollment now requires the account password: V-2)
	reqEnroll := httptest.NewRequest(http.MethodPost, "/realms/acme/account/mfa/enroll", strings.NewReader(url.Values{
		"_csrf":            {reg.RawCSRFToken},
		"current_password": {"carol-strong-password-15"},
	}.Encode()))
	reqEnroll.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqEnroll.AddCookie(ssoCookie)
	reqEnroll.AddCookie(csrfCookie)
	wEnroll := httptest.NewRecorder()
	mux.ServeHTTP(wEnroll, reqEnroll)
	if wEnroll.Code != http.StatusSeeOther || !strings.Contains(wEnroll.Header().Get("Location"), "?tab=mfa") {
		t.Fatalf("expected redirect to ?tab=mfa after enroll, got %d (%q)", wEnroll.Code, wEnroll.Header().Get("Location"))
	}

	// QR PNG renders cleanly with Cache-Control: no-store
	reqQR := httptest.NewRequest(http.MethodGet, "/realms/acme/account/mfa/qr", nil)
	reqQR.AddCookie(ssoCookie)
	wQR := httptest.NewRecorder()
	mux.ServeHTTP(wQR, reqQR)
	if wQR.Code != http.StatusOK || wQR.Header().Get("Content-Type") != "image/png" || wQR.Header().Get("Cache-Control") != "no-store" || !bytes.HasPrefix(wQR.Body.Bytes(), []byte{0x89, 0x50, 0x4E, 0x47}) {
		t.Fatalf("expected valid PNG QR code with no-store, got code=%d ct=%q", wQR.Code, wQR.Header().Get("Content-Type"))
	}

	// Confirm pending TOTP & obtain 10 recovery codes
	enrollInfo, err := env.PendingEnrollment(ctx, rlOpt, reg.User.ID, "carol@example.com")
	if err != nil {
		t.Fatalf("PendingEnrollment: %v", err)
	}
	totpCode, _ := totp.GenerateCode(enrollInfo.Secret, fixedNow)
	reqConf := httptest.NewRequest(http.MethodPost, "/realms/acme/account/mfa/confirm", strings.NewReader(url.Values{
		"_csrf": {reg.RawCSRFToken},
		"code":  {totpCode},
	}.Encode()))
	reqConf.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqConf.AddCookie(ssoCookie)
	reqConf.AddCookie(csrfCookie)
	wConf := httptest.NewRecorder()
	mux.ServeHTTP(wConf, reqConf)
	if wConf.Code != http.StatusOK || !strings.Contains(wConf.Body.String(), "recovery-grid") {
		t.Fatalf("expected recovery codes displayed after TOTP confirmation, got %d", wConf.Code)
	}

	// 5. Next login challenges at /realms/acme/mfa and verifies TOTP into AMR=["pwd","otp"] session
	wLogin2 := httptest.NewRecorder()
	mux.ServeHTTP(wLogin2, httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil))
	var loginCSRF *http.Cookie
	for _, c := range wLogin2.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			loginCSRF = c
		}
	}
	reqLoginSubmit := httptest.NewRequest(http.MethodPost, "/realms/acme/login", strings.NewReader(url.Values{
		"_csrf":      {loginCSRF.Value},
		"identifier": {"carol@example.com"},
		"password":   {"carol-strong-password-15"},
	}.Encode()))
	reqLoginSubmit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLoginSubmit.AddCookie(loginCSRF)
	wLoginSubmit := httptest.NewRecorder()
	mux.ServeHTTP(wLoginSubmit, reqLoginSubmit)
	if wLoginSubmit.Code != http.StatusSeeOther || wLoginSubmit.Header().Get("Location") != "/realms/acme/mfa" {
		t.Fatalf("expected 303 -> /realms/acme/mfa, got %d (%q)", wLoginSubmit.Code, wLoginSubmit.Header().Get("Location"))
	}
	var mfaCookie *http.Cookie
	for _, c := range wLoginSubmit.Result().Cookies() {
		if c.Name == sessioncookie.MFAChallengeCookieName {
			mfaCookie = c
		}
	}
	if mfaCookie == nil {
		t.Fatal("expected signed MFA challenge cookie")
	}

	// Advance clock by 30s for fresh TOTP code
	fixedNow = fixedNow.Add(30 * time.Second)
	nextCode, _ := totp.GenerateCode(enrollInfo.Secret, fixedNow)
	reqMFA := httptest.NewRequest(http.MethodPost, "/realms/acme/mfa", strings.NewReader(url.Values{
		"_csrf": {loginCSRF.Value},
		"code":  {nextCode},
	}.Encode()))
	reqMFA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqMFA.AddCookie(loginCSRF)
	reqMFA.AddCookie(mfaCookie)
	wMFA := httptest.NewRecorder()
	mux.ServeHTTP(wMFA, reqMFA)
	if wMFA.Code != http.StatusSeeOther || wMFA.Header().Get("Location") != "/realms/acme/account" {
		t.Fatalf("expected 303 -> /account after MFA verification, got %d (%q)", wMFA.Code, wMFA.Header().Get("Location"))
	}
	var mfaSSO *http.Cookie
	for _, c := range wMFA.Result().Cookies() {
		if c.Name == sessioncookie.UserSessionCookieName {
			mfaSSO = c
		}
	}
	if mfaSSO == nil {
		t.Fatal("expected SSO cookie after MFA verification")
	}
	sess, _, err := env.ValidateSession(ctx, rlOpt, mfaSSO.Value)
	if err != nil || !slices.Contains(sess.AMR, "otp") {
		t.Fatalf("expected valid session with AMR otp, got sess=%+v err=%v", sess, err)
	}

	// 6. Mandatory MFA onboarding flow when mfa_policy == "required"
	rlReq := rlOpt
	rlReq.Settings.MFAPolicy = "required"
	hReq, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rlReq.Slug: rlReq},
		MFA:          env,
		MFACookieKey: []byte("0123456789abcdef0123456789abcdef"),
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	muxReq := http.NewServeMux()
	hReq.RegisterRoutes(muxReq)

	// A verified user signing in to an mfa_policy=required realm goes straight to /mfa/setup
	if _, err := env.CreateUserWithOptions(ctx, rlReq.ID, "administrator", nil, map[string]any{"name": "Dana Costa", "email": "dana@example.com"},
		"dana-strong-password-15", inbound.CreateUserOptions{EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	wSetupLogin := httptest.NewRecorder()
	muxReq.ServeHTTP(wSetupLogin, httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil))
	var reqCSRF *http.Cookie
	for _, c := range wSetupLogin.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			reqCSRF = c
		}
	}
	reqRegSetup := httptest.NewRequest(http.MethodPost, "/realms/acme/login", strings.NewReader(url.Values{
		"_csrf":      {reqCSRF.Value},
		"identifier": {"dana@example.com"},
		"password":   {"dana-strong-password-15"},
	}.Encode()))
	reqRegSetup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRegSetup.AddCookie(reqCSRF)
	wRegSetup := httptest.NewRecorder()
	muxReq.ServeHTTP(wRegSetup, reqRegSetup)
	if wRegSetup.Code != http.StatusSeeOther || wRegSetup.Header().Get("Location") != "/realms/acme/mfa/setup" {
		t.Fatalf("expected 303 -> /mfa/setup on mfa_policy=required, got %d (%q)", wRegSetup.Code, wRegSetup.Header().Get("Location"))
	}
	var setupCookie *http.Cookie
	for _, c := range wRegSetup.Result().Cookies() {
		if c.Name == sessioncookie.MFAChallengeCookieName {
			setupCookie = c
		}
	}
	if setupCookie == nil {
		t.Fatal("expected MFA setup challenge cookie")
	}

	reqSetupPage := httptest.NewRequest(http.MethodGet, "/realms/acme/mfa/setup", nil)
	reqSetupPage.AddCookie(setupCookie)
	wSetupPage := httptest.NewRecorder()
	muxReq.ServeHTTP(wSetupPage, reqSetupPage)
	if wSetupPage.Code != http.StatusOK || !strings.Contains(wSetupPage.Body.String(), "/realms/acme/mfa/setup/qr") {
		t.Fatalf("expected setup page with QR image URL, got %d", wSetupPage.Code)
	}

	dana, err := env.LookupByLoginIdentifier(ctx, rlReq.ID, "dana@example.com")
	if err != nil {
		t.Fatalf("lookup dana: %v", err)
	}
	danaEnroll, err := env.PendingEnrollment(ctx, rlReq, dana.ID, "dana@example.com")
	if err != nil {
		t.Fatalf("dana pending enrollment: %v", err)
	}
	setupCode, _ := totp.GenerateCode(danaEnroll.Secret, fixedNow)
	reqSetupConfirm := httptest.NewRequest(http.MethodPost, "/realms/acme/mfa/setup", strings.NewReader(url.Values{
		"_csrf": {reqCSRF.Value},
		"code":  {setupCode},
	}.Encode()))
	reqSetupConfirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSetupConfirm.AddCookie(reqCSRF)
	reqSetupConfirm.AddCookie(setupCookie)
	wSetupConfirm := httptest.NewRecorder()
	muxReq.ServeHTTP(wSetupConfirm, reqSetupConfirm)
	if wSetupConfirm.Code != http.StatusOK || !strings.Contains(wSetupConfirm.Body.String(), "recovery-grid") {
		t.Fatalf("expected recovery codes page on mfa/setup confirm, got %d", wSetupConfirm.Code)
	}

	// The setup challenge was obtained with the password alone: once a factor is active it must not
	// start another enrollment that would replace it.
	reqReplay := httptest.NewRequest(http.MethodGet, "/realms/acme/mfa/setup", nil)
	reqReplay.AddCookie(setupCookie)
	wReplay := httptest.NewRecorder()
	muxReq.ServeHTTP(wReplay, reqReplay)
	if wReplay.Code != http.StatusSeeOther || wReplay.Header().Get("Location") != "/realms/acme/login" {
		t.Fatalf("a setup challenge must be refused once TOTP is active, got %d (%q)", wReplay.Code, wReplay.Header().Get("Location"))
	}
	if _, err := env.PendingEnrollment(ctx, rlReq, dana.ID, "dana@example.com"); err == nil {
		t.Fatal("a refused setup challenge must not leave a pending enrollment")
	}
}

func TestMFAChallengeRateLimitEndsTheChallenge(t *testing.T) {
	env := newTestEnv(true)
	rl := env.realm
	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		MFA:          env,
		MFACookieKey: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	userID := uuid.NewV7()
	env.mfaRateLimited = true
	issue := httptest.NewRecorder()
	h.issueMFAChallengeCookie(issue, httptest.NewRequest(http.MethodPost, "/realms/acme/login", nil), rl, userID, mfaPurposeVerify, "")
	challenge := issue.Result().Cookies()[0]

	form := url.Values{"_csrf": {"csrf-token-with-at-least-32-characters"}, "code": {"123456"}}
	req := httptest.NewRequest(http.MethodPost, "/realms/acme/mfa", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(challenge)
	req.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: "csrf-token-with-at-least-32-characters"})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 once the MFA attempt budget is spent, got %d", w.Code)
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		if c.Name == sessioncookie.MFAChallengeCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("expected the MFA challenge cookie to be cleared, forcing a new password sign-in")
	}
}

func TestAccountMFADeviceChangeRequiresPasswordAndActiveFactor(t *testing.T) {
	env := newTestEnv(true)
	rl := env.realm
	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		MFA:          env,
		MFACookieKey: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	const activeSecret = "JBSWY3DPEHPK3PXP"
	reg := env.seedUserSession(t, rl, map[string]any{"name": "Dora", "email": "dora@example.com"}, "dora-strong-password-15")
	env.mu.Lock()
	env.mfaEnabled[reg.User.ID] = true
	env.mfaSecrets[reg.User.ID] = activeSecret
	env.mu.Unlock()

	post := func(path, password, code string) *httptest.ResponseRecorder {
		form := url.Values{"_csrf": {reg.RawCSRFToken}}
		if password != "" {
			form.Set("current_password", password)
		}
		if code != "" {
			form.Set("code", code)
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken})
		req.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	const enroll = "/realms/acme/account/mfa/enroll"
	pending := func() bool {
		env.mu.Lock()
		defer env.mu.Unlock()
		_, ok := env.mfaPending[reg.User.ID]
		return ok
	}
	activeCode, _ := totp.GenerateCode(activeSecret, env.now())

	if w := post(enroll, "", ""); w.Code == http.StatusSeeOther || pending() {
		t.Fatalf("a session alone must not start a device change while MFA is active (status %d)", w.Code)
	}
	if w := post(enroll, "wrong-password-123456", activeCode); w.Code == http.StatusSeeOther || pending() {
		t.Fatalf("a wrong password must not start a device change (status %d)", w.Code)
	}
	if w := post(enroll, "dora-strong-password-15", ""); w.Code == http.StatusSeeOther || pending() {
		t.Fatalf("the password alone must not start a device change (status %d)", w.Code)
	}
	if w := post(enroll, "dora-strong-password-15", "000000"); w.Code == http.StatusSeeOther || pending() {
		t.Fatalf("a wrong code of the active factor must not start a device change (status %d)", w.Code)
	}
	if w := post("/realms/acme/account/mfa/disable", "dora-strong-password-15", ""); !env.mfaEnabledFor(reg.User.ID) {
		t.Fatalf("the password alone must not disable the active factor (status %d)", w.Code)
	}
	if w := post(enroll, "dora-strong-password-15", activeCode); w.Code != http.StatusSeeOther || !pending() {
		t.Fatalf("the password and a current code must start the device change, got %d pending=%v", w.Code, pending())
	}
}

func TestMFAChallengeDiesWithThePassword(t *testing.T) {
	env := newTestEnv(true)
	rl := env.realm
	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		MFA:          env,
		MFACookieKey: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	reg := env.seedUserSession(t, rl, map[string]any{"name": "Eve", "email": "eve@example.com"}, "eve-strong-password-15")
	issue := httptest.NewRecorder()
	if !h.issueMFAChallengeCookie(issue, httptest.NewRequest(http.MethodPost, "/realms/acme/login", nil), rl, reg.User.ID, mfaPurposeVerify, "") {
		t.Fatal("issue challenge")
	}
	challenge := issue.Result().Cookies()[0]
	page := func() int {
		req := httptest.NewRequest(http.MethodGet, "/realms/acme/mfa", nil)
		req.AddCookie(challenge)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code
	}
	if code := page(); code != http.StatusOK {
		t.Fatalf("a fresh challenge must open the MFA page, got %d", code)
	}
	env.mu.Lock()
	env.passwords[reg.User.ID] = "eve-new-password-after-reset"
	env.mu.Unlock()
	if code := page(); code != http.StatusSeeOther {
		t.Fatalf("a challenge issued before a password change must be refused, got %d", code)
	}
}

func TestLogoutConfirmationPagePostsTheEndSessionParameters(t *testing.T) {
	env := newTestEnv(true)
	rl := env.realm
	h, err := NewHandler(Deps{Auth: env, Identity: env, Realms: mapRealmReader{rl.Slug: rl}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	if !IsAuthUIPath("/realms/acme/logout/confirm") || IsAuthUIPath("/realms/acme/logout") {
		t.Fatal("only the confirmation page belongs to the auth UI; /logout stays with the OIDC provider")
	}

	q := url.Values{"client_id": {"app"}, "post_logout_redirect_uri": {"https://app.example/bye"}, "state": {"st\"<x"}, "ui_locales": {"en"}, "extra": {"dropped"}}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/realms/acme/logout/confirm?"+q.Encode(), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("confirmation page: HTTP %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`action="/realms/acme/logout"`, `method="post"`,
		`name="client_id" value="app"`, `name="post_logout_redirect_uri" value="https://app.example/bye"`,
		`name="state" value="st&#34;&lt;x"`, `name="ui_locales" value="en"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("confirmation page lacks %s:\n%s", want, body)
		}
	}
	if strings.Contains(body, "dropped") {
		t.Fatal("only end-session parameters may be carried to the form")
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the confirmation page must not be cached")
	}
	// Browsers apply form-action to the redirect that follows the POST, so the RP origin is allowed.
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://app.example") {
		t.Fatalf("CSP must allow the post-logout redirect origin: %s", csp)
	}
	for raw, want := range map[string]string{
		"https://app.example:8443/bye?x=1": "https://app.example:8443",
		"javascript:alert(1)":              "",
		"https://user@app.example/":        "",
		"/relative":                        "",
		"https://a.example;script-src*/":   "",
	} {
		if got := redirectOrigin(raw); got != want {
			t.Errorf("redirectOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}
