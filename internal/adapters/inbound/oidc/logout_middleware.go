package oidc

import (
	"net/http"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

type logoutResponseWriter struct {
	http.ResponseWriter
	state      *oidcentity.LogoutCookieState
	slug       string
	secure     bool
	wroteHeads bool
}

func (w *logoutResponseWriter) WriteHeader(code int) {
	if !w.wroteHeads {
		w.wroteHeads = true
		if code >= 300 && code < 400 && w.state.ClearCookie && w.slug != "" {
			sessioncookie.ClearUserSessionCookies(w.ResponseWriter, w.slug, w.secure)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *logoutResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeads {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// withLogoutState wraps an end-session request so TerminateSessionFromRequest can identify the
// browser's SSO session and the response can clear its cookies.
func withLogoutState(w http.ResponseWriter, r *http.Request, cookieSecure bool) (http.ResponseWriter, *http.Request) {
	state := &oidcentity.LogoutCookieState{}
	if c, err := r.Cookie(sessioncookie.UserSessionCookieName); err == nil && len(c.Value) <= 256 {
		state.RawSessionCookie = c.Value
	}
	rc, _ := oidcentity.RealmFromContext(r.Context())
	lw := &logoutResponseWriter{ResponseWriter: w, state: state, slug: rc.Slug, secure: cookieSecure}
	return lw, r.WithContext(oidcentity.WithLogoutCookieState(r.Context(), state))
}
