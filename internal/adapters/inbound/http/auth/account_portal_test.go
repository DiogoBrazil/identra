package authhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
	"github.com/pquerna/otp/totp"
)

func TestAccountPortalLayoutCSPProfileSeparationAndAccessibility(t *testing.T) {
	env := newTestEnv(false)
	rl := env.realm
	rl.Subtitle = "Portal do colaborador"
	rl.Theme.PrimaryColor = "#1d4ed8"
	rl.Settings.RecoveryEmailAttribute = "email"
	logos := newLogoReader(&rl, minimalValidPNG)

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Logos:        logos,
		MFA:          env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	reg := env.seedUserSession(t, rl, map[string]any{
		"name":  "Ana Souza",
		"email": "ana@example.com",
	}, "ana-strong-password-15")
	// Mark e-mail verified and set CreatedAt
	verifiedAt := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	env.mu.Lock()
	u := env.users[reg.User.ID]
	u.EmailVerifiedAt = &verifiedAt
	u.CreatedAt = verifiedAt
	env.users[reg.User.ID] = u
	env.mu.Unlock()

	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	getTab := func(tab string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab="+tab, nil)
		req.AddCookie(ssoCookie)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Profile tab: strict CSP (script-src 'self', no unsafe-inline), skip link, per-tab title, editable vs managed separation, verified email badge, branding
	wProfile := getTab("profile")
	if wProfile.Code != http.StatusOK {
		t.Fatalf("profile status = %d", wProfile.Code)
	}
	csp := wProfile.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("unexpected CSP: %q", csp)
	}
	body := wProfile.Body.String()
	for _, want := range []string{
		`<title>Perfil — Minha conta — Acme Corp</title>`,
		`href="#portal-main-heading"`,
		`<span class="brand-logo">`,
		`<p class="brand-subtitle">Portal do colaborador</p>`,
		`theme.css`,
		`class="portal-sidebar"`,
		`class="portal-nav"`,
		`action="/realms/acme/account/profile"`,
		`name="attr_name"`,
		`class="portal-meta-list"`,
		`ana@example.com`,
		`E-mail verificado`,
		`10/12/2026`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("profile HTML missing %q", want)
		}
	}
	// Read-only email must be rendered in metadata list, not as an editable input
	if strings.Contains(body, `name="attr_email"`) {
		t.Fatalf("read-only email should not render an editable form input")
	}

	// Security tab: distinct title and guidance aside
	wSec := getTab("security")
	if wSec.Code != http.StatusOK || !strings.Contains(wSec.Body.String(), `<title>Senha — Minha conta — Acme Corp</title>`) || !strings.Contains(wSec.Body.String(), `class="portal-aside-card"`) {
		t.Fatalf("unexpected security tab rendering: status=%d", wSec.Code)
	}

	// Sessions tab: current session sorted first, disambiguated revoke button, danger zone disclosure
	olderSess := authentity.Session{
		ID:            uuid.NewV7(),
		RealmID:       rl.ID,
		UserID:        reg.User.ID,
		AuthTime:      time.Now().UTC().Add(-2 * time.Hour),
		AMR:           []string{"pwd"},
		ExpiresAt:     time.Now().UTC().Add(22 * time.Hour),
		IdleExpiresAt: time.Now().UTC().Add(1 * time.Hour),
	}
	env.mu.Lock()
	env.sessions["older-session-token"] = olderSess
	env.mu.Unlock()

	wSess := getTab("sessions")
	sessBody := wSess.Body.String()
	if wSess.Code != http.StatusOK || !strings.Contains(sessBody, `<title>Sessões — Minha conta — Acme Corp</title>`) {
		t.Fatalf("unexpected sessions tab status=%d", wSess.Code)
	}
	idxCurrent := strings.Index(sessBody, "session-item-current")
	idxOther := strings.Index(sessBody, olderSess.ID.String()[:8])
	if idxCurrent < 0 || idxOther < 0 || idxCurrent > idxOther {
		t.Fatalf("expected current session rendered before older session (cur=%d, other=%d)", idxCurrent, idxOther)
	}
	if !strings.Contains(sessBody, `<span class="visually-hidden"> sessão #`+olderSess.ID.String()[:8]+`</span>`) {
		t.Fatalf("expected disambiguated accessible name on revoke button")
	}
	if !strings.Contains(sessBody, `class="portal-disclosure portal-disclosure-danger"`) {
		t.Fatalf("expected danger-zone disclosure for revoke-all")
	}
}

func TestAccountPortalProfileOnlyReadOnlyFieldsOmitsForm(t *testing.T) {
	env := newTestEnv(false)
	env.schema.Definition = identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{
				ID:              uuid.NewV7(),
				Name:            "email",
				Label:           "E-mail",
				Type:            identityentity.TypeEmail,
				Required:        true,
				LoginIdentifier: true,
				VisibleToUser:   true,
				EditableByUser:  false,
			},
		},
	}
	rl := env.realm
	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		CookieSecure: true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	reg := env.seedUserSession(t, rl, map[string]any{"email": "ro@example.com"}, "readonly-strong-password-15")
	req := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile", nil)
	req.AddCookie(&http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken})
	req.AddCookie(&http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if strings.Contains(body, `action="/realms/acme/account/profile"`) {
		t.Fatalf("expected profile form omitted when all attributes are read-only")
	}
	if !strings.Contains(body, `class="portal-meta-list"`) || !strings.Contains(body, "ro@example.com") {
		t.Fatalf("expected read-only metadata list rendered")
	}
}

func TestAccountPortalMFADisclosureReopensOnError(t *testing.T) {
	env := newTestEnv(false)
	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	env.now = func() time.Time { return fixedNow }

	rl := env.realm
	rl.Settings.MFAPolicy = "optional"
	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		MFA:          env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	reg := env.seedUserSession(t, rl, map[string]any{"name": "Lia Lima", "email": "lia@example.com"}, "lia-strong-password-15")
	ctx := context.Background()
	enroll, err := env.EnrollTOTP(ctx, rl, reg.User.ID, "lia@example.com")
	if err != nil {
		t.Fatalf("EnrollTOTP: %v", err)
	}
	code, _ := totp.GenerateCode(enroll.Secret, fixedNow)
	if _, err := env.ConfirmTOTP(ctx, rl, reg.User.ID, code, &reg.Session.ID); err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}

	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	post := func(path string, vals url.Values) *httptest.ResponseRecorder {
		vals.Set("_csrf", reg.RawCSRFToken)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(ssoCookie)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// Failed rotation keeps rotate disclosure open, not disable
	wRotate := post("/realms/acme/account/mfa/enroll", url.Values{
		"current_password": {"wrong-password"},
		"code":             {"000000"},
	})
	if wRotate.Code != http.StatusOK || !strings.Contains(wRotate.Body.String(), `<details class="portal-disclosure" open>`) {
		t.Fatalf("expected rotate disclosure open on error, got %d", wRotate.Code)
	}
	if strings.Contains(wRotate.Body.String(), `<details class="portal-disclosure portal-disclosure-danger" open>`) {
		t.Fatalf("disable disclosure should remain closed when rotate failed")
	}

	// Failed disable keeps disable disclosure open
	wDisable := post("/realms/acme/account/mfa/disable", url.Values{
		"current_password": {"wrong-password"},
		"code":             {"000000"},
	})
	if wDisable.Code != http.StatusOK || !strings.Contains(wDisable.Body.String(), `<details class="portal-disclosure portal-disclosure-danger" open>`) {
		t.Fatalf("expected disable disclosure open on error, got %d", wDisable.Code)
	}
	_ = inbound.CreateUserOptions{}
}

func TestAccountPortalSelfDeletionDisabledAndEnabledFlows(t *testing.T) {
	env := newTestEnv(false)
	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	env.now = func() time.Time { return fixedNow }

	rl := env.realm
	rl.Settings.SelfDeletionEnabled = false

	newMux := func(realmCfg *realmentity.Realm) *http.ServeMux {
		h, err := NewHandler(Deps{
			Auth:         env,
			Identity:     env,
			Realms:       mapRealmReader{realmCfg.Slug: *realmCfg},
			MFA:          env,
			CookieSecure: true,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		mux := http.NewServeMux()
		h.RegisterRoutes(mux)
		return mux
	}

	reg := env.seedUserSession(t, rl, map[string]any{"name": "Marina Costa", "email": "marina@example.com"}, "marina-strong-password-15")
	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	// 1. Disabled in realm: profile hides delete section and POST /account/delete returns 403
	muxDisabled := newMux(&rl)
	reqGetDisabled := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile", nil)
	reqGetDisabled.AddCookie(ssoCookie)
	reqGetDisabled.AddCookie(csrfCookie)
	wGetDisabled := httptest.NewRecorder()
	muxDisabled.ServeHTTP(wGetDisabled, reqGetDisabled)
	if wGetDisabled.Code != http.StatusOK || strings.Contains(wGetDisabled.Body.String(), "/account/delete") {
		t.Fatalf("delete form must be hidden when self_deletion_enabled is false")
	}

	formVals := url.Values{
		"_csrf":            {reg.RawCSRFToken},
		"current_password": {"marina-strong-password-15"},
		"confirm_delete":   {"true"},
	}
	reqPostDisabled := httptest.NewRequest(http.MethodPost, "/realms/acme/account/delete", strings.NewReader(formVals.Encode()))
	reqPostDisabled.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPostDisabled.AddCookie(ssoCookie)
	reqPostDisabled.AddCookie(csrfCookie)
	wPostDisabled := httptest.NewRecorder()
	muxDisabled.ServeHTTP(wPostDisabled, reqPostDisabled)
	if wPostDisabled.Code != http.StatusForbidden {
		t.Fatalf("POST /account/delete when disabled = %d, want 403", wPostDisabled.Code)
	}

	// 2. Enable self-deletion + enable MFA for Marina
	rl.Settings.SelfDeletionEnabled = true
	muxEnabled := newMux(&rl)

	ctx := context.Background()
	enroll, err := env.EnrollTOTP(ctx, rl, reg.User.ID, "marina@example.com")
	if err != nil {
		t.Fatalf("EnrollTOTP: %v", err)
	}
	validCode, _ := totp.GenerateCode(enroll.Secret, fixedNow)
	if _, err := env.ConfirmTOTP(ctx, rl, reg.User.ID, validCode, &reg.Session.ID); err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}

	// Profile renders danger section with password + 2FA code + confirm checkbox
	reqGetEnabled := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile", nil)
	reqGetEnabled.AddCookie(ssoCookie)
	reqGetEnabled.AddCookie(csrfCookie)
	wGetEnabled := httptest.NewRecorder()
	muxEnabled.ServeHTTP(wGetEnabled, reqGetEnabled)
	bodyEnabled := wGetEnabled.Body.String()
	for _, want := range []string{`action="/realms/acme/account/delete"`, `id="delete_account_pw"`, `id="delete_account_code"`, `name="confirm_delete"`} {
		if !strings.Contains(bodyEnabled, want) {
			t.Fatalf("enabled profile missing %q", want)
		}
	}

	postDelete := func(vals url.Values) *httptest.ResponseRecorder {
		vals.Set("_csrf", reg.RawCSRFToken)
		req := httptest.NewRequest(http.MethodPost, "/realms/acme/account/delete", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(ssoCookie)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		muxEnabled.ServeHTTP(rec, req)
		return rec
	}

	// Missing confirmation checkbox keeps disclosure open with alert-error
	wNoConfirm := postDelete(url.Values{"current_password": {"marina-strong-password-15"}, "code": {validCode}})
	if wNoConfirm.Code != http.StatusOK || !strings.Contains(wNoConfirm.Body.String(), `<details class="portal-disclosure portal-disclosure-danger" open>`) || !strings.Contains(wNoConfirm.Body.String(), "alert-error") {
		t.Fatalf("missing confirm_delete should reopen disclosure with error, got %d", wNoConfirm.Code)
	}

	// Invalid MFA code keeps disclosure open and preserves account
	wBadMFA := postDelete(url.Values{"current_password": {"marina-strong-password-15"}, "code": {"000000"}, "confirm_delete": {"true"}})
	if wBadMFA.Code != http.StatusOK || !strings.Contains(wBadMFA.Body.String(), `<details class="portal-disclosure portal-disclosure-danger" open>`) {
		t.Fatalf("invalid MFA code should reopen disclosure, got %d", wBadMFA.Code)
	}

	// Advance clock by 30s for a fresh TOTP code and delete account cleanly
	fixedNow = fixedNow.Add(30 * time.Second)
	freshCode, _ := totp.GenerateCode(enroll.Secret, fixedNow)
	wOK := postDelete(url.Values{"current_password": {"marina-strong-password-15"}, "code": {freshCode}, "confirm_delete": {"true"}})
	if wOK.Code != http.StatusSeeOther || wOK.Header().Get("Location") != "/realms/acme/login?account_deleted=1" {
		t.Fatalf("expected 303 -> /realms/acme/login?account_deleted=1, got %d (%q)", wOK.Code, wOK.Header().Get("Location"))
	}

	// Cookies must be expired
	var clearedSSO, clearedCSRF bool
	for _, c := range wOK.Result().Cookies() {
		if c.Name == sessioncookie.UserSessionCookieName && c.MaxAge < 0 {
			clearedSSO = true
		}
		if c.Name == sessioncookie.AuthCSRFCookieName && c.MaxAge < 0 {
			clearedCSRF = true
		}
	}
	if !clearedSSO || !clearedCSRF {
		t.Fatalf("expected SSO and CSRF cookies cleared after self-deletion: sso=%v csrf=%v", clearedSSO, clearedCSRF)
	}

	// Login page with ?account_deleted=1 displays confirmation banner
	wLogin := httptest.NewRecorder()
	muxEnabled.ServeHTTP(wLogin, httptest.NewRequest(http.MethodGet, "/realms/acme/login?account_deleted=1", nil))
	if wLogin.Code != http.StatusOK || !strings.Contains(wLogin.Body.String(), "alert-success") || !strings.Contains(wLogin.Body.String(), "excluída permanentemente") {
		t.Fatalf("expected account deleted confirmation banner on login page, got %d", wLogin.Code)
	}

	// Old session cookie can no longer access /account
	reqAfter := httptest.NewRequest(http.MethodGet, "/realms/acme/account", nil)
	reqAfter.AddCookie(ssoCookie)
	wAfter := httptest.NewRecorder()
	muxEnabled.ServeHTTP(wAfter, reqAfter)
	if wAfter.Code != http.StatusSeeOther || wAfter.Header().Get("Location") != "/realms/acme/login" {
		t.Fatalf("expected redirect to login after account deletion, got %d (%q)", wAfter.Code, wAfter.Header().Get("Location"))
	}
}

func TestDecimalStepAndAccountLanguagePersistence(t *testing.T) {
	env := newTestEnv(true)
	env.schema.Definition.Attributes = append(env.schema.Definition.Attributes,
		identityentity.AttributeDefinition{
			ID:             uuid.NewV7(),
			Name:           "peso",
			Label:          "Peso",
			Type:           identityentity.TypeDecimal,
			VisibleToUser:  true,
			EditableByUser: true,
			DisplayOrder:   3,
		},
		identityentity.AttributeDefinition{
			ID:             uuid.NewV7(),
			Name:           "idade",
			Label:          "Idade",
			Type:           identityentity.TypeInteger,
			VisibleToUser:  true,
			EditableByUser: true,
			DisplayOrder:   4,
		},
	)
	rl := env.realm
	rl.Settings.SelfRegistrationEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"
	env.enableVerification(&rl)

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Verification: env,
		CookieSecure: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// FE-12: register and account must render step="any" for decimal and step="1" for integer.
	wReg := httptest.NewRecorder()
	mux.ServeHTTP(wReg, httptest.NewRequest(http.MethodGet, "/realms/acme/register", nil))
	if wReg.Code != http.StatusOK {
		t.Fatalf("register expected 200, got %d", wReg.Code)
	}
	if !strings.Contains(wReg.Body.String(), `id="attr_peso"`) || !strings.Contains(wReg.Body.String(), `type="number" step="any"`) {
		t.Fatalf("register decimal field missing step=\"any\"")
	}
	if !strings.Contains(wReg.Body.String(), `id="attr_idade"`) || !strings.Contains(wReg.Body.String(), `type="number" step="1"`) {
		t.Fatalf("register integer field missing step=\"1\"")
	}

	sess := env.seedUserSession(t, rl, map[string]any{"name": "Ana", "email": "ana@example.com", "peso": 1}, "ana-strong-password-15")
	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: sess.RawSessionToken}

	reqAcc := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile&lang=en", nil)
	reqAcc.AddCookie(ssoCookie)
	wAcc := httptest.NewRecorder()
	mux.ServeHTTP(wAcc, reqAcc)
	if wAcc.Code != http.StatusOK {
		t.Fatalf("account expected 200, got %d", wAcc.Code)
	}
	if !strings.Contains(wAcc.Body.String(), `type="number" step="any"`) {
		t.Fatalf("account decimal field missing step=\"any\"")
	}
	// FE-26: language links must point to absolute /realms/{slug}/account path and persist via cookie.
	if !strings.Contains(wAcc.Body.String(), `href="/realms/acme/account?tab=profile&lang=en"`) &&
		!strings.Contains(wAcc.Body.String(), `href="/realms/acme/account?tab=profile&amp;lang=en"`) {
		t.Fatalf("language switcher must use absolute account path")
	}
	var langCookie *http.Cookie
	for _, c := range wAcc.Result().Cookies() {
		if c.Name == authweb.LangCookieName {
			langCookie = c
		}
	}
	if langCookie == nil || langCookie.Value != "en" {
		t.Fatalf("expected %s=en cookie, got %+v", authweb.LangCookieName, langCookie)
	}

	// Switching to another tab without ?lang= must stay in English via the cookie.
	reqSec := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=security", nil)
	reqSec.AddCookie(ssoCookie)
	reqSec.AddCookie(langCookie)
	wSec := httptest.NewRecorder()
	mux.ServeHTTP(wSec, reqSec)
	if wSec.Code != http.StatusOK || !strings.Contains(wSec.Body.String(), `<html lang="en">`) {
		t.Fatalf("expected security tab to remain in English, got %d", wSec.Code)
	}
}

func TestHybridToastAndDismissibleAlertMarkup(t *testing.T) {
	env := newTestEnv(false)
	rl := env.realm
	rl.Settings.RecoveryEmailAttribute = "email"

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		CookieSecure: true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	reg := env.seedUserSession(t, rl, map[string]any{"name": "Ana", "email": "ana@example.com"}, "ana-strong-password-15")
	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: reg.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: reg.RawCSRFToken}

	// 1. Account success notice renders as 3s auto-dismissing toast with notification region
	reqOK := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile&notice=email_changed", nil)
	reqOK.AddCookie(ssoCookie)
	reqOK.AddCookie(csrfCookie)
	wOK := httptest.NewRecorder()
	mux.ServeHTTP(wOK, reqOK)
	okBody := wOK.Body.String()
	for _, want := range []string{
		`id="auth-toast-region"`,
		`role="region"`,
		`aria-label="Notificações"`,
		`data-dismiss-label="Fechar aviso"`,
		`class="alert alert-success" role="status" data-toast="true" data-toast-duration="3000"`,
		`Tudo certo! Seu novo e-mail foi confirmado`,
	} {
		if !strings.Contains(okBody, want) {
			t.Fatalf("account success HTML missing %q", want)
		}
	}

	// 2. Account error alert renders inline with data-dismissible="true" (never auto-dismiss toast)
	formBad := url.Values{
		"_csrf":            {reg.RawCSRFToken},
		"current_password": {"wrong-password"},
		"new_password":     {"new-valid-password-15"},
		"confirm_password": {"new-valid-password-15"},
	}
	reqErr := httptest.NewRequest(http.MethodPost, "/realms/acme/account/password", strings.NewReader(formBad.Encode()))
	reqErr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqErr.AddCookie(ssoCookie)
	reqErr.AddCookie(csrfCookie)
	wErr := httptest.NewRecorder()
	mux.ServeHTTP(wErr, reqErr)
	errBody := wErr.Body.String()
	if !strings.Contains(errBody, `class="alert alert-error" role="alert" data-dismissible="true"`) {
		t.Fatalf("account error HTML missing dismissible inline alert")
	}
	if strings.Contains(errBody, `data-toast="true"`) {
		t.Fatalf("account error alert must not use auto-dismiss toast")
	}

	// 3. Login success banner (?account_deleted=1) also renders as 3s toast, while dedicated error page stays permanent
	wLogin := httptest.NewRecorder()
	mux.ServeHTTP(wLogin, httptest.NewRequest(http.MethodGet, "/realms/acme/login?account_deleted=1", nil))
	if !strings.Contains(wLogin.Body.String(), `class="alert alert-success" role="status" data-toast="true" data-toast-duration="3000"`) {
		t.Fatalf("login success HTML missing 3s toast attributes")
	}

	wBadCSRF := httptest.NewRecorder()
	reqCSRF := httptest.NewRequest(http.MethodPost, "/realms/acme/login", strings.NewReader("identifier=a&password=b"))
	reqCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(wBadCSRF, reqCSRF)
	if strings.Contains(wBadCSRF.Body.String(), `data-dismissible="true"`) || strings.Contains(wBadCSRF.Body.String(), `data-toast="true"`) {
		t.Fatalf("dedicated error.html page must keep error message permanent")
	}
}
