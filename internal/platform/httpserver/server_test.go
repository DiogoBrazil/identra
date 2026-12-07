package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdministrativeAndPublicHostsAreIsolated(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	router := NewRouter(Dependencies{
		PublicHost:     "sso.example.test",
		AdminHost:      "admin.example.test:443",
		CookieSecure:   true,
		OIDCHandler:    ok,
		AdminUIHandler: ok,
		RegisterAPI: func(mux *http.ServeMux) {
			mux.Handle("/api/v1/admin/auth/me", ok)
		},
	})
	for _, tc := range []struct {
		host, target string
		status       int
	}{
		{"admin.example.test", "/admin/", http.StatusNoContent},
		{"admin.example.test", "/api/v1/admin/auth/me", http.StatusNoContent},
		{"admin.example.test", "/realms/example/jwks", http.StatusNotFound},
		{"sso.example.test", "/realms/example/jwks", http.StatusNoContent},
		{"sso.example.test", "/api/v1/admin/auth/me", http.StatusNotFound},
		{"unknown.example.test", "/admin/", http.StatusNotFound},
		{"unknown.example.test", "/healthz", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+tc.target, nil)
		req.Header.Set("X-Forwarded-Host", "admin.example.test")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s%s returned %d, want %d", tc.host, tc.target, rec.Code, tc.status)
		}
	}
}

func TestHealthzReadyzAndSecurityHeaders(t *testing.T) {
	router := NewRouter(Dependencies{
		CookieSecure: true,
		ReadyCheck: func(context.Context) error {
			return nil
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS header when CookieSecure=true")
	}

	unready := NewRouter(Dependencies{
		ReadyCheck: func(context.Context) error {
			return errors.New("db down")
		},
	})
	recReady := httptest.NewRecorder()
	unready.ServeHTTP(recReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when ReadyCheck fails, got %d", recReady.Code)
	}

	withAdmin := NewRouter(Dependencies{
		AdminUIHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("admin-ui"))
		}),
	})
	recRedir := httptest.NewRecorder()
	withAdmin.ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "/admin", nil))
	if recRedir.Code != http.StatusFound || recRedir.Header().Get("Location") != "/admin/" {
		t.Fatalf("expected 302 redirect to /admin/, got %d (%q)", recRedir.Code, recRedir.Header().Get("Location"))
	}
	recUI := httptest.NewRecorder()
	withAdmin.ServeHTTP(recUI, httptest.NewRequest(http.MethodGet, "/admin/", nil))
	if recUI.Code != http.StatusOK || recUI.Body.String() != "admin-ui" {
		t.Fatalf("expected AdminUIHandler response, got %d (%q)", recUI.Code, recUI.Body.String())
	}
}
