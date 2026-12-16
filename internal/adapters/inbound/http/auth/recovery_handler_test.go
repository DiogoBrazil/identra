package authhttp

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func TestRecoveryPagesAntiEnumerationContextAndRealmIsolation(t *testing.T) {
	env := newTestEnv(true)
	rlA := env.realm
	rlA.Settings.PasswordResetEnabled = true
	rlA.Settings.RecoveryEmailAttribute = "email"
	rlB := realmentity.Realm{
		ID:          uuid.NewV7(),
		Slug:        "beta",
		DisplayName: "Beta",
		Status:      realmentity.StatusActive,
		Settings:    realmentity.DefaultSettings(),
	}

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rlA.Slug: rlA, rlB.Slug: rlB},
		Recovery:     env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	env.seedUserSession(t, rlA, map[string]any{"name": "Ana", "email": "ana@example.com"}, "ana-strong-password-15")

	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	// Realm B has not enabled recovery: the pages do not exist there, and its login page has no link.
	if w := get("/realms/beta/forgot-password"); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a realm without password reset, got %d", w.Code)
	}
	if strings.Contains(get("/realms/beta/login").Body.String(), "forgot-password") {
		t.Fatal("login page links to password reset in a realm that disabled it")
	}
	if !strings.Contains(get("/realms/acme/login").Body.String(), "forgot-password") {
		t.Fatal("login page must link to password reset when it is available")
	}

	page := get("/realms/acme/forgot-password?authRequestID=req-123")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `value="req-123"`) {
		t.Fatalf("forgot page must render and keep the authorization request, got %d", page.Code)
	}
	var csrf *http.Cookie
	for _, c := range page.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			csrf = c
		}
	}
	if csrf == nil {
		t.Fatal("missing CSRF cookie")
	}

	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		form.Set("_csrf", csrf.Value)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(csrf)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	known := post("/realms/acme/forgot-password", url.Values{"identifier": {"ana@example.com"}, "auth_request_id": {"req-123"}})
	unknown := post("/realms/acme/forgot-password", url.Values{"identifier": {"ghost@example.com"}, "auth_request_id": {"req-123"}})
	if known.Code != http.StatusOK || unknown.Code != http.StatusOK {
		t.Fatalf("forgot submit must answer 200 for any identifier, got %d / %d", known.Code, unknown.Code)
	}
	if strings.Contains(unknown.Body.String(), "ghost@example.com") != strings.Contains(known.Body.String(), "ana@example.com") {
		t.Fatal("responses for known and unknown identifiers differ")
	}
	if len(env.recoveryLinks) != 1 {
		t.Fatalf("expected exactly one reset e-mail, got %d", len(env.recoveryLinks))
	}
	link, _ := url.Parse(env.recoveryLinks[0])
	token := link.Query().Get("token")
	if link.Query().Get("authRequestID") != "req-123" {
		t.Fatalf("reset link must preserve the authorization request: %s", link)
	}

	if w := get("/realms/acme/reset-password?token=bogus"); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for an invalid reset token, got %d", w.Code)
	}
	if w := get("/realms/beta/reset-password?token=" + url.QueryEscape(token)); w.Code != http.StatusNotFound {
		t.Fatalf("a token must not be usable through another realm, got %d", w.Code)
	}
	if w := post("/realms/acme/reset-password", url.Values{"token": {token}, "new_password": {"brand-new-password-15"}, "confirm_password": {"different-password-15"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("mismatched confirmation must be rejected, got %d", w.Code)
	}
	done := post("/realms/acme/reset-password", url.Values{"token": {token}, "auth_request_id": {"req-123"}, "new_password": {"brand-new-password-15"}, "confirm_password": {"brand-new-password-15"}})
	if done.Code != http.StatusOK || !strings.Contains(done.Body.String(), `value="req-123"`) {
		t.Fatalf("reset must succeed and return to the login with the authorization request, got %d", done.Code)
	}
	if _, err := env.AuthenticatePassword(t.Context(), rlA, "ana@example.com", "brand-new-password-15", "10.0.0.2", "ua"); err != nil {
		t.Fatalf("login with new password: %v", err)
	}
}

func TestResetPasswordRendersFreshLoginCSRF(t *testing.T) {
	env := newTestEnv(true)
	rl := env.realm
	rl.Settings.PasswordResetEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Recovery:     env,
		CookieSecure: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	env.seedUserSession(t, rl, map[string]any{"name": "Ana", "email": "ana@example.com"}, "ana-strong-password-15")

	srv := httptest.NewServer(mux)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	csrfRe := regexp.MustCompile(`name="_csrf"\s+value="([^"]+)"`)
	extractCSRF := func(body string) string {
		m := csrfRe.FindStringSubmatch(body)
		if len(m) < 2 {
			t.Fatalf("missing _csrf hidden input")
		}
		return m[1]
	}

	resp, err := client.Get(srv.URL + "/realms/acme/forgot-password")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf1 := extractCSRF(string(b))

	resp, err = client.PostForm(srv.URL+"/realms/acme/forgot-password", url.Values{
		"_csrf":      {csrf1},
		"identifier": {"ana@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	link, _ := url.Parse(env.recoveryLinks[0])
	token := link.Query().Get("token")

	resp, err = client.PostForm(srv.URL+"/realms/acme/reset-password", url.Values{
		"_csrf":            {csrf1},
		"token":            {token},
		"new_password":     {"brand-new-password-15"},
		"confirm_password": {"brand-new-password-15"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resetBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset-password expected 200, got %d", resp.StatusCode)
	}
	csrfFresh := extractCSRF(string(resetBody))

	// Submitting the rendered login form immediately must succeed (303), not fail with 403.
	resp, err = client.PostForm(srv.URL+"/realms/acme/login", url.Values{
		"_csrf":      {csrfFresh},
		"identifier": {"ana@example.com"},
		"password":   {"brand-new-password-15"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("immediate login after password reset expected 303, got %d", resp.StatusCode)
	}
}
