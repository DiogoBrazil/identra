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

	// Profile tab: strict Zero-JS CSP, skip link, per-tab title, editable vs managed separation, verified email badge, branding
	wProfile := getTab("profile")
	if wProfile.Code != http.StatusOK {
		t.Fatalf("profile status = %d", wProfile.Code)
	}
	csp := wProfile.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'none'") || !strings.Contains(csp, "style-src 'self'") {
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
