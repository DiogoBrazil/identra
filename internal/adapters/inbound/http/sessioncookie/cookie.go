// Package sessioncookie centralizes realm-scoped SSO HTTP cookie names and clearing logic
// shared between the SSR auth HTTP adapter and the OIDC RP-initiated logout HTTP adapter.
package sessioncookie

import "net/http"

const (
	// AdminSessionCookieName is the isolated cookie name for the admin API.
	AdminSessionCookieName = "identra_admin_session"
	// AdminCSRFCookieName mirrors the admin CSRF token for same-origin JS across tabs (/admin).
	AdminCSRFCookieName = "identra_admin_csrf"
	// UserSessionCookieName is the realm-isolated SSO cookie (Path=/realms/{slug}).
	UserSessionCookieName = "identra_sso_session"
	// AuthCSRFCookieName is the realm-isolated CSRF token cookie for SSR forms.
	AuthCSRFCookieName = "identra_auth_csrf"
	// MFAChallengeCookieName holds the signed short-lived state between password verification and MFA completion.
	MFAChallengeCookieName = "identra_mfa_challenge"
	// LoginBindingCookieName binds a pending OIDC authorization request to the browser that
	// started /authorize, defeating authorization-code injection / login CSRF. Path=/realms/{slug}.
	LoginBindingCookieName = "identra_login_binding"
)

// ClearUserSessionCookies expires the realm-scoped SSO session and CSRF cookies.
func ClearUserSessionCookies(w http.ResponseWriter, slug string, secure bool) {
	path := "/realms/" + slug
	for _, name := range []string{UserSessionCookieName, AuthCSRFCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     path,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
	}
}
