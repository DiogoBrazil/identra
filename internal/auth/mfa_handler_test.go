package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

func TestMFASSRFlowsAccountPortalThemeAndFriendlyFallbacks(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, _, rlOpt := setupAuthTestService(t, true)
	cipher, _ := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	auditSvc := audit.NewService(noopAudit{})

	mfaRepo := newMemMFARepo()
	mfaSvc := NewMFAService(mfaRepo, cipher, auditSvc)
	fixedNow := time.Now().UTC().Truncate(30 * time.Second)
	mfaSvc.now = func() time.Time { return fixedNow }
	authSvc.SetMFAService(mfaSvc)

	// Custom theme + valid 1x1 PNG logo on rlOpt
	png1x1 := base64.StdEncoding.EncodeToString([]byte{
		0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
		0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
		0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
		0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
		0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
		0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
		0x42, 0x60, 0x82,
	})
	rlOpt.Theme = realm.Theme{
		PrimaryColor:  "#0d5c63",
		DefaultLocale: "pt-BR",
		LogoMIME:      "image/png",
		LogoBase64:    png1x1,
	}

	h, err := NewHandler(authSvc, idSvc, mapRealmReader{rlOpt.Slug: rlOpt}, true, nil)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.SetMFAService(mfaSvc, []byte("0123456789abcdef0123456789abcdef"))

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
	mux.ServeHTTP(wLogo, httptest.NewRequest(http.MethodGet, "/realms/acme/static/logo", nil))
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
	reg := seedUserSession(t, authSvc, rlOpt, map[string]any{"name": "Carol Silva", "email": "carol@example.com"}, "carol-strong-password-15")
	ssoCookie := &http.Cookie{Name: UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: AuthCSRFCookieName, Value: reg.RawCSRFToken}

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

	// Enroll TOTP from account portal
	reqEnroll := httptest.NewRequest(http.MethodPost, "/realms/acme/account/mfa/enroll", strings.NewReader(url.Values{
		"_csrf": {reg.RawCSRFToken},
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
	enrollInfo, err := mfaSvc.PendingEnrollment(ctx, rlOpt, reg.User.ID, "carol@example.com")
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
		if c.Name == AuthCSRFCookieName {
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
		if c.Name == MFAChallengeCookieName {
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
		if c.Name == UserSessionCookieName {
			mfaSSO = c
		}
	}
	if mfaSSO == nil {
		t.Fatal("expected SSO cookie after MFA verification")
	}
	sess, _, err := authSvc.ValidateSession(ctx, rlOpt, mfaSSO.Value)
	if err != nil || !slices.Contains(sess.AMR, "otp") {
		t.Fatalf("expected valid session with AMR otp, got sess=%+v err=%v", sess, err)
	}

	// 6. Mandatory MFA onboarding flow when mfa_policy == "required"
	rlReq := rlOpt
	rlReq.Settings.MFAPolicy = "required"
	hReq, err := NewHandler(authSvc, idSvc, mapRealmReader{rlReq.Slug: rlReq}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	hReq.SetMFAService(mfaSvc, []byte("0123456789abcdef0123456789abcdef"))
	muxReq := http.NewServeMux()
	hReq.RegisterRoutes(muxReq)

	// A verified user signing in to an mfa_policy=required realm goes straight to /mfa/setup
	if _, err := idSvc.CreateUserWithOptions(ctx, rlReq.ID, "administrator", nil, map[string]any{"name": "Dana Costa", "email": "dana@example.com"},
		"dana-strong-password-15", identity.CreateUserOptions{EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	wSetupLogin := httptest.NewRecorder()
	muxReq.ServeHTTP(wSetupLogin, httptest.NewRequest(http.MethodGet, "/realms/acme/login", nil))
	var reqCSRF *http.Cookie
	for _, c := range wSetupLogin.Result().Cookies() {
		if c.Name == AuthCSRFCookieName {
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
		if c.Name == MFAChallengeCookieName {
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

	dana, err := idSvc.LookupByLoginIdentifier(ctx, rlReq.ID, "dana@example.com")
	if err != nil {
		t.Fatalf("lookup dana: %v", err)
	}
	danaEnroll, err := mfaSvc.PendingEnrollment(ctx, rlReq, dana.ID, "dana@example.com")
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
}
