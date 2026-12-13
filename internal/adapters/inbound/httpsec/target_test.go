package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
)

func TestExtractPublicTargetAndPathSafety(t *testing.T) {
	proxyPrefix := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	t.Run("direct public request normalizes default port", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://SSO.Example.com:443/realms/acme/token?ignored=1", nil)
		target, err := httpsec.ExtractPublicTarget(req, "https://sso.example.com", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := target.PublicHTU(); got != "https://sso.example.com/realms/acme/token" {
			t.Fatalf("PublicHTU = %q", got)
		}
		if target.RawQuery != "ignored=1" {
			t.Fatalf("RawQuery = %q", target.RawQuery)
		}
	})

	t.Run("trusted proxy headers accepted when matching", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/realms/acme/api/v1/users?limit=10", nil)
		req.RemoteAddr = "10.1.2.3:4567"
		req.Header.Set("X-Forwarded-Host", "sso.example.com:443")
		req.Header.Set("X-Forwarded-Proto", "https")
		target, err := httpsec.ExtractPublicTarget(req, "https://sso.example.com", proxyPrefix)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := target.PublicHTU(); got != "https://sso.example.com/realms/acme/api/v1/users" {
			t.Fatalf("PublicHTU = %q", got)
		}
	})

	t.Run("untrusted peer sending X-Forwarded-Host fails target validation", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://sso.example.com/realms/acme/token", nil)
		req.RemoteAddr = "198.51.100.10:1234"
		req.Header.Set("X-Forwarded-Host", "evil.example.com")
		if _, err := httpsec.ExtractPublicTarget(req, "https://sso.example.com", proxyPrefix); err == nil {
			t.Fatal("expected error for untrusted forwarded headers")
		}
	})

	t.Run("mismatched Host fails target validation", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://evil.example.com/realms/acme/token", nil)
		if _, err := httpsec.ExtractPublicTarget(req, "https://sso.example.com", nil); err == nil {
			t.Fatal("expected error for host mismatch")
		}
	})

	t.Run("ambiguous paths rejected", func(t *testing.T) {
		for _, bad := range []string{
			"https://sso.example.com/realms/acme//token",
			"https://sso.example.com/realms/acme/%2ftoken",
			"https://sso.example.com/realms/acme/%2Ftoken",
			"https://sso.example.com/realms/acme/%5ctoken",
			"https://sso.example.com/realms/acme/../token",
			"https://sso.example.com/realms/acme/%00token",
			"https://sso.example.com/realms/acme/%2e%2e/token",
			"https://sso.example.com/realms/acme/%0atoken",
		} {
			req := httptest.NewRequest(http.MethodPost, bad, nil)
			if err := httpsec.ValidatePathSafety(req); err == nil {
				t.Errorf("ValidatePathSafety accepted ambiguous path %q", bad)
			}
		}
	})
}
