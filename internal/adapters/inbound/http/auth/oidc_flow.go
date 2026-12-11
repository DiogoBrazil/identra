package authhttp

import (
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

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
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidAuthRequest)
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

	if err := h.flowStore.CompleteAuthRequest(r.Context(), rl.ID, req.ID, sess, false); err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.AuthRequestFailed)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/authorize/callback?id="+url.QueryEscape(req.ID), http.StatusSeeOther)
}

func (h *Handler) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	rl, _, _, ok := h.requireUserSession(w, r)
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
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidAuthRequest)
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
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidAuthRequest)
		return
	}

	if r.FormValue("decision") != "allow" {
		_ = h.flowStore.CancelAuthRequest(r.Context(), rl.ID, req.ID)
		redirectOIDCError(w, r, req.RedirectURI, "access_denied", req.State)
		return
	}

	if err := h.flowStore.CompleteAuthRequest(r.Context(), rl.ID, req.ID, sess, true); err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.AuthRequestFailed)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/authorize/callback?id="+url.QueryEscape(req.ID), http.StatusSeeOther)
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
