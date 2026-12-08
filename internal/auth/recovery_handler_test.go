package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/realm"
)

func TestRecoveryPagesAntiEnumerationContextAndRealmIsolation(t *testing.T) {
	authSvc, idSvc, _, _, rlA := setupAuthTestService(t, true)
	rlA.Settings.PasswordResetEnabled = true
	rlA.Settings.RecoveryEmailAttribute = "email"
	rlB := realm.Realm{ID: uuid.New(), Slug: "beta", DisplayName: "Beta", Status: realm.StatusActive, Settings: realm.DefaultSettings()}

	h, err := NewHandler(authSvc, idSvc, mapRealmReader{rlA.Slug: rlA, rlB.Slug: rlB}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	notifier := &captureNotifier{}
	tokens := newMemActionTokenRepo()
	memRepo := authSvc.repo.(*memAuthRepo)
	tokens.onReset = func(realmID, userID uuid.UUID, newHash string) {
		_ = memRepo.UpdatePasswordCredential(t.Context(), realmID, userID, newHash)
		_, _ = memRepo.RevokeAllUserSessions(t.Context(), realmID, userID, audit.Event{})
	}
	h.SetRecoveryService(NewRecoveryService(tokens, idSvc, authSvc.hasher, notifier, nil, "https://id.example.test"))
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	if _, err := authSvc.RegisterSelf(t.Context(), rlA, map[string]any{"name": "Ana", "email": "ana@example.com"}, "ana-strong-password-15", "10.0.0.1", "ua"); err != nil {
		t.Fatal(err)
	}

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
		if c.Name == AuthCSRFCookieName {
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
	if len(notifier.links) != 1 {
		t.Fatalf("expected exactly one reset e-mail, got %d", len(notifier.links))
	}
	link, _ := url.Parse(notifier.links[0])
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
	if _, err := authSvc.AuthenticatePassword(t.Context(), rlA, "ana@example.com", "brand-new-password-15", "10.0.0.2", "ua"); err != nil {
		t.Fatalf("login with new password: %v", err)
	}
}
