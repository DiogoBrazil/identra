package authhttp

import (
	"net/http"
	"net/url"
	"strings"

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
	csrfToken, err := h.ensureCSRFCookie(w, r, rl.Slug)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
		return
	}
	data := h.basePageData(rl, msg, msg.LogoutConfirmTitle, false, csrfToken)
	q := r.URL.Query()
	for _, name := range endSessionParams {
		if v := q.Get(name); v != "" && len(v) <= 2048 {
			data.LogoutParams = append(data.LogoutParams, hiddenParam{Name: name, Value: v})
		}
	}
	h.renderWithFormAction(w, http.StatusOK, "logout_confirm.html", data, redirectOrigin(q.Get("post_logout_redirect_uri")))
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
