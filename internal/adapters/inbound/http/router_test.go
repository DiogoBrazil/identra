package http

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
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

func TestHealthProbeLogLevels(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ready := true
	router := NewRouter(Dependencies{
		Logger: logger,
		ReadyCheck: func(context.Context) error {
			if ready {
				return nil
			}
			return errors.New("db down")
		},
		OIDCHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
	})
	serve := func(path string) string {
		buf.Reset()
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
		return buf.String()
	}

	if out := serve("/healthz"); out != "" {
		t.Fatalf("successful /healthz must not log at info, got %q", out)
	}
	if out := serve("/readyz"); out != "" {
		t.Fatalf("successful /readyz must not log at info, got %q", out)
	}
	ready = false
	if out := serve("/readyz"); !bytes.Contains([]byte(out), []byte("status=503")) {
		t.Fatalf("failed /readyz must log at info, got %q", out)
	}
	if out := serve("/realms/example/jwks"); !bytes.Contains([]byte(out), []byte("http_request")) {
		t.Fatalf("regular requests must log at info, got %q", out)
	}
}

func TestEveryRequestContextIsBoundedBelowWriteTimeout(t *testing.T) {
	var deadline time.Time
	var ok bool
	router := NewRouter(Dependencies{
		OIDCHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			deadline, ok = r.Context().Deadline()
			w.WriteHeader(http.StatusNoContent)
		}),
	})
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/realms/acme/jwks", nil))
	end := time.Now()
	if !ok {
		t.Fatal("request context has no deadline")
	}
	if remaining := deadline.Sub(end); remaining <= 0 || remaining > RequestDeadline || RequestDeadline >= 30*time.Second {
		t.Fatalf("unexpected request deadline %v (limit %v)", remaining, RequestDeadline)
	}
}

// A trusted proxy that rewrites Host for an HTTPS upstream (as Caddy >= 2.11 does) still routes
// by the client's authority in X-Forwarded-Host; the same header from any other peer is ignored.
func TestHostSplitUsesForwardedHostOnlyFromTrustedProxies(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	router := NewRouter(Dependencies{
		PublicHost:     "sso.example.test",
		AdminHost:      "admin.example.test",
		CookieSecure:   true,
		OIDCHandler:    ok,
		AdminUIHandler: ok,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	})
	for _, tc := range []struct {
		peer, forwardedHost, target string
		status                      int
	}{
		{"10.0.0.5:4000", "admin.example.test", "/admin/", http.StatusNoContent},
		{"10.0.0.5:4000", "sso.example.test", "/realms/acme/jwks", http.StatusNoContent},
		{"10.0.0.5:4000", "sso.example.test", "/admin/", http.StatusNotFound},
		{"10.0.0.5:4000", "other.example.test", "/realms/acme/jwks", http.StatusNotFound},
		{"192.0.2.9:4000", "admin.example.test", "/admin/", http.StatusNotFound},
		{"192.0.2.9:4000", "sso.example.test", "/realms/acme/jwks", http.StatusNotFound},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://identra-1:8443"+tc.target, nil)
		req.RemoteAddr = tc.peer
		req.Header.Set("X-Forwarded-Host", tc.forwardedHost)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("peer %s X-Forwarded-Host %s %s returned %d, want %d", tc.peer, tc.forwardedHost, tc.target, rec.Code, tc.status)
		}
	}
}

func TestNonCanonicalPathsAreRejectedNotRedirected(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	router := NewRouter(Dependencies{OIDCHandler: ok, AdminUIHandler: ok})
	for target, want := range map[string]int{
		"/realms/acme/.well-known/openid-configuration": http.StatusNoContent,
		"/admin/": http.StatusNoContent,
		"/admin":  http.StatusFound,
		"/realms/acme//.well-known/openid-configuration": http.StatusBadRequest,
		"/realms/acme/./token":                           http.StatusBadRequest,
		"/realms/acme/api/v1/../token":                   http.StatusBadRequest,
		"/realms//acme/token":                            http.StatusBadRequest,
		"/realms/acme/token/.":                           http.StatusBadRequest,
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = target
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("%s returned %d, want %d", target, rec.Code, want)
		}
	}
}

func TestDocsPortalIsPublicOnBothHostsAndKeepsItsOwnCSP(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	docs := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "docs-policy")
		w.WriteHeader(http.StatusOK)
	})
	for _, split := range []bool{false, true} {
		deps := Dependencies{
			CookieSecure:   true,
			OIDCHandler:    ok,
			AdminUIHandler: ok,
			DocsHandler:    docs,
			RegisterAPI: func(mux *http.ServeMux) {
				mux.Handle("/api/v1/admin/auth/me", ok)
			},
		}
		if split {
			deps.PublicHost, deps.AdminHost = "sso.example.test", "admin.example.test"
		}
		router := NewRouter(deps)
		for _, tc := range []struct {
			host, target string
			status       int
		}{
			{"sso.example.test", "/docs/", http.StatusOK},
			{"sso.example.test", "/docs", http.StatusOK},
			{"sso.example.test", "/docs/integracao/frontend/", http.StatusOK},
			{"admin.example.test", "/docs/", http.StatusOK},
		} {
			req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+tc.target, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Errorf("split=%v %s%s returned %d, want %d", split, tc.host, tc.target, rec.Code, tc.status)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != "docs-policy" {
				t.Errorf("split=%v %s%s CSP %q, want the docs handler's policy", split, tc.host, tc.target, got)
			}
			if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("split=%v %s%s lost the global security headers", split, tc.host, tc.target)
			}
		}
		if split {
			req := httptest.NewRequest(http.MethodGet, "https://sso.example.test/api/v1/admin/auth/me", nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("admin API reachable on the public host: %d", rec.Code)
			}
		}
	}
}

func TestAvatarRoutesBodyLimitIsolation(t *testing.T) {
	echoRead := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf [64 * 1024]byte
		for {
			_, err := r.Body.Read(buf[:])
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				break
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	router := NewRouter(Dependencies{
		OIDCHandler: echoRead,
		RegisterAPI: func(mux *http.ServeMux) {
			mux.Handle("/api/v1/admin/", echoRead)
		},
	})

	payload15MiB := make([]byte, 1536*1024)
	payload3MiB := make([]byte, 3*1024*1024)

	cases := []struct {
		name   string
		method string
		path   string
		body   []byte
		want   int
	}{
		{"register accepts 1.5 MiB", http.MethodPost, "/realms/acme/register", payload15MiB, http.StatusOK},
		{"register rejects 3 MiB", http.MethodPost, "/realms/acme/register", payload3MiB, http.StatusRequestEntityTooLarge},
		{"account avatar accepts 1.5 MiB", http.MethodPost, "/realms/acme/account/avatar", payload15MiB, http.StatusOK},
		{"account avatar rejects 3 MiB", http.MethodPost, "/realms/acme/account/avatar", payload3MiB, http.StatusRequestEntityTooLarge},
		{"admin user avatar accepts 1.5 MiB", http.MethodPut, "/api/v1/admin/realms/r1/users/u1/avatar", payload15MiB, http.StatusOK},
		{"admin user avatar rejects 3 MiB", http.MethodPut, "/api/v1/admin/realms/r1/users/u1/avatar", payload3MiB, http.StatusRequestEntityTooLarge},
		{"login stays capped at 1 MiB", http.MethodPost, "/realms/acme/login", payload15MiB, http.StatusRequestEntityTooLarge},
		{"account profile stays capped at 1 MiB", http.MethodPost, "/realms/acme/account/profile", payload15MiB, http.StatusRequestEntityTooLarge},
		{"admin realm logo stays capped at 1 MiB", http.MethodPut, "/api/v1/admin/realms/r1/logo", payload15MiB, http.StatusRequestEntityTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(tc.body))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("%s %s returned %d, want %d", tc.method, tc.path, rec.Code, tc.want)
			}
		})
	}
}
