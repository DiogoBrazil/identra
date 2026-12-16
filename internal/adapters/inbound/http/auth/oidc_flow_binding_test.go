package authhttp

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	oidc "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

// TestVerifyLoginBinding covers the single chokepoint that defeats authorization-code injection /
// login CSRF (V-1): the browser completing a pending authorization request must present the opaque
// login-binding cookie whose SHA-256 was persisted at /authorize.
func TestVerifyLoginBinding(t *testing.T) {
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	sum := sha256.Sum256(nonce)
	cookieVal := base64.RawURLEncoding.EncodeToString(nonce)

	withCookie := func(v string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/realms/acme/oidc/login", nil)
		if v != "" {
			r.AddCookie(&http.Cookie{Name: sessioncookie.LoginBindingCookieName, Value: v})
		}
		return r
	}

	bound := oidc.PendingAuthRequest{LoginBindingHash: sum[:]}
	unbound := oidc.PendingAuthRequest{} // legacy request with no hash

	cases := []struct {
		name string
		req  oidc.PendingAuthRequest
		r    *http.Request
		want bool
	}{
		{"matching cookie accepted", bound, withCookie(cookieVal), true},
		{"missing cookie rejected", bound, withCookie(""), false},
		{"wrong cookie rejected", bound, withCookie(base64.RawURLEncoding.EncodeToString([]byte("not-the-nonce-not-the-nonce-xxxx"))), false},
		{"malformed cookie rejected", bound, withCookie("!!!not-base64!!!"), false},
		{"empty hash is backward-compatible", unbound, withCookie(""), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := verifyLoginBinding(tc.r, tc.req); got != tc.want {
				t.Fatalf("verifyLoginBinding = %v, want %v", got, tc.want)
			}
		})
	}
}
