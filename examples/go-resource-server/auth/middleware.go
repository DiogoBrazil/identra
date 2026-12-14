package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

type principalKey struct{}

// PrincipalFrom returns the caller authenticated by Middleware.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// #region middleware
// Middleware authenticates every request and puts the Principal in the context. Failures answer
// 401 with a DPoP challenge (RFC 9449 §7.1) so clients know how to retry.
func (c *Config) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := c.Validate(r)
		if err != nil {
			var ae *AuthError
			if !errors.As(err, &ae) {
				ae = &AuthError{http.StatusUnauthorized, "invalid_token", "authentication failed"}
			}
			w.Header().Set("WWW-Authenticate", `DPoP error="`+ae.Code+`", error_description="`+ae.Description+`", algs="ES256"`)
			writeJSON(w, ae.Status, map[string]string{"error": ae.Code, "error_description": ae.Description})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// RequireScope answers 403 when the authenticated token lacks scope. Authentication (401) says
// WHO is calling; authorization (403) says whether that caller may do THIS.
func RequireScope(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFrom(r.Context())
		if !ok || !p.HasScope(scope) {
			w.Header().Set("WWW-Authenticate", `DPoP error="insufficient_scope", scope="`+scope+`", algs="ES256"`)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_scope", "error_description": "requires " + scope})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// #endregion middleware

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
