package authhttp

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"uuid"

	authweb "github.com/DiogoBrazil/identra/web/auth"
)

// endSessionParams are the RP-Initiated Logout parameters the confirmation form carries to /logout.
var endSessionParams = []string{"client_id", "post_logout_redirect_uri", "state", "ui_locales", "logout_hint"}

// handleLogoutConfirmPage asks the user to confirm ending the SSO session. The OIDC provider sends
// here every GET /logout without id_token_hint, so a link or an image on another site cannot sign
// the user out; the form posts the same parameters back to /logout from this origin.
func (h *Handler) handleLogoutConfirmPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	// The provider accepts the confirming POST only with this token (double-submit).
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.LogoutConfirmTitle, false, csrfToken)
	q := r.URL.Query()
	for _, name := range endSessionParams {
		if v := q.Get(name); v != "" && len(v) <= 2048 {
			data.LogoutParams = append(data.LogoutParams, hiddenParam{Name: name, Value: v})
		}
	}
	// Reflect the redirect origin into the CSP form-action only when it is actually registered for
	// the client (R-1): the provider validates it again before redirecting, but we avoid widening
	// form-action to an attacker-chosen origin on this page in the first place.
	formActionOrigin := h.allowedLogoutRedirectOrigin(r, rl.ID, q.Get("client_id"), q.Get("post_logout_redirect_uri"))
	h.renderWithFormAction(w, http.StatusOK, "logout_confirm.html", data, formActionOrigin)
}

// allowedLogoutRedirectOrigin returns scheme://host of postLogout only when it is a registered
// post_logout_redirect_uri of the named client; otherwise "". When no client reader is wired it
// falls back to a well-formed-origin check to preserve prior behavior.
func (h *Handler) allowedLogoutRedirectOrigin(r *http.Request, realmID uuid.UUID, clientID, postLogout string) string {
	origin := redirectOrigin(postLogout)
	if origin == "" {
		return ""
	}
	if h.clients == nil || clientID == "" {
		return origin
	}
	c, err := h.clients.GetByClientID(r.Context(), realmID, clientID)
	if err != nil {
		return ""
	}
	if slices.Contains(c.PostLogoutRedirectURIs, postLogout) {
		return origin
	}
	return ""
}

// redirectOrigin returns scheme://host of an absolute http(s) URI, or "" when it is not one. The
// provider still validates the URI against the client's registration before redirecting.
func redirectOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return ""
	}
	// The value lands in a response header: accept only host[:port] characters.
	for _, c := range strings.ToLower(u.Host) {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-:[]", c) {
			return ""
		}
	}
	return u.Scheme + "://" + u.Host
}
