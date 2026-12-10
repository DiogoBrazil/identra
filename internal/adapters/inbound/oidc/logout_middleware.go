package oidc

import (
	"crypto/subtle"
	"net/http"
	"net/url"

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

// logoutConfirmed decides whether an end-session request may proceed, writing the response itself
// when it may not. A request with id_token_hint names the session through a token only its client
// holds, so it proceeds as RP-Initiated Logout allows. Without a hint the session would be chosen by
// the browser's cookie alone, letting any page log the user out with a link or an image. Such a GET
// is redirected to a confirmation page, and only that page's same-origin POST ends the session: the
// POST must carry the page's anti-forgery token (double-submit against the auth UI CSRF cookie), so
// a browser that sends no Sec-Fetch-Site header is protected as well.
func logoutConfirmed(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return true // zitadel answers other methods itself
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid logout request", http.StatusBadRequest)
		return false
	}
	if r.Form.Get("id_token_hint") != "" {
		return true
	}
	if r.Method == http.MethodGet {
		rc, _ := oidcentity.RealmFromContext(r.Context())
		target := "/realms/" + url.PathEscape(rc.Slug) + "/logout/confirm"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		http.Error(w, "logout must be confirmed on the identity provider", http.StatusForbidden)
		return false
	}
	if !logoutCSRFValid(r) {
		http.Error(w, "logout must be confirmed on the identity provider", http.StatusForbidden)
		return false
	}
	return true
}

// logoutCSRFValid compares the form's _csrf field with the auth UI CSRF cookie the confirmation page set.
func logoutCSRFValid(r *http.Request) bool {
	formToken := r.PostForm.Get("_csrf")
	c, err := r.Cookie(sessioncookie.AuthCSRFCookieName)
	if err != nil || len(c.Value) < 32 || formToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(formToken), []byte(c.Value)) == 1
}
