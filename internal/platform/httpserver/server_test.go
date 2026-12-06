package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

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
}
