package authhttp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	oidc "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realm "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

// verifyLoginBinding enforces that the browser completing an authorization request is the one that
// started /authorize (V-1: authorization-code injection / login CSRF). The /authorize handler sets
// an opaque login-binding cookie and persists only its SHA-256 on the request; here we recompute the
// hash from the cookie and compare in constant time. A request created before the binding existed
// (empty hash) is allowed through for backward compatibility; all current requests carry one.
func verifyLoginBinding(r *http.Request, req oidc.PendingAuthRequest) bool {
	if len(req.LoginBindingHash) == 0 {
		return true
	}
	c, err := r.Cookie(sessioncookie.LoginBindingCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(nonce) == 0 {
		return false
	}
	sum := sha256.Sum256(nonce)
	return subtle.ConstantTimeCompare(sum[:], req.LoginBindingHash) == 1
}

func (h *Handler) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.flowStore == nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.OIDCUnavailable)
		return
	}

	authReqID := sanitizeAuthRequestID(r.URL.Query().Get("authRequestID"))
	if authReqID == "" {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.MissingAuthRequest)
		return
	}

	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, authReqID)
	if err != nil {
		h.authorizationError(w, r, rl, msg, err)
		return
	}
	if !verifyLoginBinding(r, req) {
		h.authorizationError(w, r, rl, msg, oidc.ErrInvalidAuthorization)
		return
	}

	var sess authentity.Session
	var sessValid bool
	if c, err := r.Cookie(sessioncookie.UserSessionCookieName); err == nil && c.Value != "" {
		if s, _, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value); err == nil {
			sess = s
			sessValid = true
		}
	}

	if req.Authenticated || req.Consented {
		h.resumeAuthorization(w, r, rl, msg, req, sess)
		return
	}
	needReauth := !sessValid
	if sessValid {
		if slices.Contains(req.Prompt, "login") && sess.AuthTime.Before(req.CreatedAt) {
			needReauth = true
		}
		if req.MaxAge != nil && time.Since(sess.AuthTime) > time.Duration(*req.MaxAge)*time.Second {
			needReauth = true
		}
	}

	if needReauth {
		if slices.Contains(req.Prompt, "none") {
			redirectOIDCError(w, r, req.RedirectURI, "login_required", req.State)
			return
		}
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login?authRequestID="+url.QueryEscape(authReqID), http.StatusSeeOther)
		return
	}

	promptConsent := slices.Contains(req.Prompt, "consent")
	if !req.Consented && (promptConsent || req.RequireConsent) {
		alreadyConsented := false
		if !promptConsent {
			alreadyConsented, _ = h.flowStore.HasConsentedScopes(r.Context(), rl.ID, sess.UserID, req.ClientRefID, req.Scopes)
		}
		if !alreadyConsented {
			if slices.Contains(req.Prompt, "none") {
				redirectOIDCError(w, r, req.RedirectURI, "consent_required", req.State)
				return
			}
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/consent?authRequestID="+url.QueryEscape(authReqID), http.StatusSeeOther)
			return
		}
	}

	h.finishAuthorization(w, r, rl, msg, req, sess, false)
}

func (h *Handler) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.flowStore == nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.OIDCUnavailable)
		return
	}

	authReqID := sanitizeAuthRequestID(r.URL.Query().Get("authRequestID"))
	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, authReqID)
	if err != nil {
		h.authorizationError(w, r, rl, msg, err)
		return
	}
	if !verifyLoginBinding(r, req) {
		h.authorizationError(w, r, rl, msg, oidc.ErrInvalidAuthorization)
		return
	}

	if req.Authenticated || req.Consented {
		h.resumeAuthorization(w, r, rl, msg, req, sess)
		return
	}
	csrfCookie, _ := r.Cookie(sessioncookie.AuthCSRFCookieName)
	csrfToken := ""
	if csrfCookie != nil {
		csrfToken = csrfCookie.Value
	} else {
		csrfToken = h.ensureCSRFCookie(w, r, rl.Slug)
	}

	data := h.basePageData(rl, msg, msg.ConsentTitle, false, csrfToken)
	data.AuthRequestID = req.ID
	data.ConsentClientName = req.ClientName
	data.ConsentScopes = req.Scopes
	// The request is already loaded: skip render's second lookup of its redirect origin.
	h.renderWithFormAction(w, http.StatusOK, "consent.html", data, redirectOrigin(req.RedirectURI))
}

func (h *Handler) handleConsentSubmit(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.flowStore == nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.OIDCUnavailable)
		return
	}
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}

	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, authReqID)
	if err != nil {
		h.authorizationError(w, r, rl, msg, err)
		return
	}
	if !verifyLoginBinding(r, req) {
		h.authorizationError(w, r, rl, msg, oidc.ErrInvalidAuthorization)
		return
	}

	if r.FormValue("decision") != "allow" {
		if req.Authenticated || req.Consented {
			h.authorizationError(w, r, rl, msg, oidc.ErrAuthorizationComplete)
			return
		}
		if err := h.flowStore.CancelAuthRequest(r.Context(), rl.ID, req.ID); err != nil {
			h.authorizationError(w, r, rl, msg, err)
			return
		}
		redirectOIDCError(w, r, req.RedirectURI, "access_denied", req.State)
		return
	}

	h.finishAuthorization(w, r, rl, msg, req, sess, true)
}

func redirectOIDCError(w http.ResponseWriter, r *http.Request, redirectURI, code, state string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, code, http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Set("error", code)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (h *Handler) authorizationError(w http.ResponseWriter, r *http.Request, rl realm.Realm, msg authweb.Messages, err error) {
	if errors.Is(err, oidc.ErrInvalidAuthorization) || errors.Is(err, oidc.ErrAuthorizationComplete) {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidAuthRequest)
		return
	}
	h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.AuthRequestFailed)
}

func (h *Handler) finishAuthorization(w http.ResponseWriter, r *http.Request, rl realm.Realm, msg authweb.Messages, req oidc.PendingAuthRequest, sess authentity.Session, save bool) {
	if !verifyLoginBinding(r, req) {
		h.authorizationError(w, r, rl, msg, oidc.ErrInvalidAuthorization)
		return
	}
	if req.Authenticated || req.Consented {
		h.resumeAuthorization(w, r, rl, msg, req, sess)
		return
	}
	err := h.flowStore.CompleteAuthRequest(r.Context(), rl.ID, req.ID, sess, save)
	if errors.Is(err, oidc.ErrAuthorizationComplete) {
		current, e := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, req.ID)
		if e != nil {
			h.authorizationError(w, r, rl, msg, e)
			return
		}
		h.resumeAuthorization(w, r, rl, msg, current, sess)
		return
	}
	if err != nil {
		h.authorizationError(w, r, rl, msg, err)
		return
	}
	redirectCallback(w, r, rl.Slug, req.ID)
}

func (h *Handler) resumeAuthorization(w http.ResponseWriter, r *http.Request, rl realm.Realm, msg authweb.Messages, req oidc.PendingAuthRequest, sess authentity.Session) {
	if !req.Authenticated || !req.Consented || req.CodeIssued || sess.ID == uuid.Nil() || sess.UserID != req.UserID || sess.ID != req.UserSessionID {
		h.authorizationError(w, r, rl, msg, oidc.ErrInvalidAuthorization)
		return
	}
	redirectCallback(w, r, rl.Slug, req.ID)
}

func redirectCallback(w http.ResponseWriter, r *http.Request, slug, id string) {
	http.Redirect(w, r, "/realms/"+url.PathEscape(slug)+"/authorize/callback?id="+url.QueryEscape(id), http.StatusSeeOther)
}
