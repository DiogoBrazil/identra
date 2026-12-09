package e2e

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	inboundhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http"
	"github.com/DiogoBrazil/identra/internal/infrastructure/telemetry"
	adminweb "github.com/DiogoBrazil/identra/web/admin"
)

func newE2ERouter(metrics *telemetry.Metrics) http.Handler {
	return inboundhttp.NewRouter(inboundhttp.Dependencies{
		Metrics:      metrics,
		CookieSecure: true,
		ReadyCheck: func(context.Context) error {
			return nil
		},
		AdminUIHandler: adminweb.Handler(),
		RegisterAPI: func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/v1/admin/echo-size", func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.ReadAll(r.Body); err != nil {
					http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
					return
				}
				w.WriteHeader(http.StatusOK)
			})
		},
	})
}

func TestSecurityHeadersEmbeddedSPACSPRedirectAndRequestID(t *testing.T) {
	metrics := telemetry.NewMetrics()
	router := newE2ERouter(metrics)

	// 1. Root "/" and "/admin" redirect 302 -> /admin/
	for _, p := range []string{"/", "/admin"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, p, nil)
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/" {
			t.Fatalf("GET %s: expected 302 -> /admin/, got %d (%q)", p, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 2. Embedded Admin SPA serves HTML with Cache-Control: no-store, strict CSP, and no inline <script>
	reqUI := httptest.NewRequest(http.MethodGet, "/admin/realms/01951234-abcd", nil)
	reqUI.Header.Set("X-Request-ID", "bad\nid/with/injection")
	recUI := httptest.NewRecorder()
	router.ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusOK {
		t.Fatalf("expected 200 on /admin/ SPA fallback, got %d (%s)", recUI.Code, recUI.Body.String())
	}
	if recUI.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on Admin SPA HTML, got %q", recUI.Header().Get("Cache-Control"))
	}
	for _, hdr := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "Content-Security-Policy", "Strict-Transport-Security"} {
		if recUI.Header().Get(hdr) == "" {
			t.Fatalf("missing security header %s on /admin/", hdr)
		}
	}
	if recUI.Header().Get("X-Frame-Options") != "DENY" || recUI.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected header values: %v", recUI.Header())
	}
	body := recUI.Body.String()
	if !strings.Contains(body, "<html lang=\"pt-BR\">") {
		t.Fatalf("expected built Admin SPA HTML, got: %s", body)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "javascript:") {
		t.Fatalf("inline script detected in CSP-protected HTML: %s", body)
	}

	// Malicious X-Request-ID must be replaced by a valid UUID
	sanitizedID := recUI.Header().Get("X-Request-ID")
	if _, err := uuid.Parse(sanitizedID); err != nil {
		t.Fatalf("expected sanitized UUID in X-Request-ID, got %q (%v)", sanitizedID, err)
	}

	// 3. Healthcheck and readiness probes enforce security headers too
	recHealth := httptest.NewRecorder()
	router.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recHealth.Code != http.StatusOK || recHealth.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("unexpected /healthz response: %d", recHealth.Code)
	}

	// 4. Request body > 1 MiB is rejected safely by maxBodyMiddleware
	oversized := bytes.Repeat([]byte("a"), (1<<20)+1024)
	recBig := httptest.NewRecorder()
	router.ServeHTTP(recBig, httptest.NewRequest(http.MethodPost, "/api/v1/admin/echo-size", bytes.NewReader(oversized)))
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1MiB request body, got %d", recBig.Code)
	}

	// 5. Internal Prometheus metrics endpoint records low-cardinality labels without UUID leakage
	recMetrics := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(recMetrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", recMetrics.Code)
	}
	metricsBody := recMetrics.Body.String()
	if !strings.Contains(metricsBody, `route="/admin/*"`) || !strings.Contains(metricsBody, `route="/healthz"`) {
		t.Fatalf("expected bounded route labels in metrics:\n%s", metricsBody)
	}
	if strings.Contains(metricsBody, "01951234-abcd") {
		t.Fatalf("UUID leaked into metrics output:\n%s", metricsBody)
	}
}
