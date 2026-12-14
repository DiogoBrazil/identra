package telemetry

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClassifyRouteNeverLeaksTenantOrUserIDs(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/healthz", "/healthz"},
		{"/readyz", "/readyz"},
		{"/admin/realms/01951234-abcd", "/admin/*"},
		{"/api/v1/admin/realms/01951234-abcd/users/9999", "/api/v1/admin/realms/*"},
		{"/realms/acme-secret-slug/oauth/token", "/realms/*/oauth/token"},
		{"/realms/acme-secret-slug/.well-known/openid-configuration", "/realms/*/.well-known/*"},
		{"/realms/acme-secret-slug/login", "/realms/*/login"},
		{"/docs/integracao/frontend/", "/docs/*"},
		{"/docs", "/docs/*"},
		{"/unknown/foo/bar", "other"},
	}
	for _, tc := range cases {
		got := ClassifyRoute(tc.path)
		if got != tc.want {
			t.Fatalf("ClassifyRoute(%q) = %q, want %q", tc.path, got, tc.want)
		}
		if strings.Contains(got, "01951234") || strings.Contains(got, "acme-secret-slug") {
			t.Fatalf("route label leaked raw path segment: %q", got)
		}
	}
}

func TestMetricsConcurrentObserveAndPrometheusOutput(t *testing.T) {
	m := NewMetrics()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				m.ObserveHTTPRequest(http.MethodPost, ClassifyRoute("/realms/demo/oauth/token"), http.StatusOK, 5*time.Millisecond)
			}
		}()
	}
	wg.Wait()

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", rec.Code)
	}
	body := rec.Body.String()
	wantLine := `identra_http_requests_total{method="POST",route="/realms/*/oauth/token",status="2xx"} 200`
	if !strings.Contains(body, wantLine) {
		t.Fatalf("expected prometheus counter %q in output:\n%s", wantLine, body)
	}
}
