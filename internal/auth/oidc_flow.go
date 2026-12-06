package auth

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"

	authweb "github.com/DiogoBrazil/identra/web/auth"
)

// PendingAuthRequest carries authorization request metadata needed by the SSR SSO and consent flow.
type PendingAuthRequest struct {
	ID             string
	ClientRefID    uuid.UUID
	ClientID       string
	ClientName     string
	RedirectURI    string
	State          string
	Scopes         []string
	Prompt         []string
	MaxAge         *int
	RequireConsent bool
	UserID         uuid.UUID
	UserSessionID  uuid.UUID
	Authenticated  bool
	Consented      bool
	CreatedAt      time.Time
}

// AuthFlowStore abstracts OIDC authorization request and user consent persistence for the auth UI.
type AuthFlowStore interface {
	GetPendingAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) (PendingAuthRequest, error)
	HasConsentedScopes(ctx context.Context, realmID, userID, clientRefID uuid.UUID, requiredScopes []string) (bool, error)
	SaveConsent(ctx context.Context, realmID, userID, clientRefID uuid.UUID, grantedScopes []string) error
	CompleteAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string, userID, userSessionID uuid.UUID, authTime time.Time, amr []string, acr string, clientRefID uuid.UUID) error
	CancelAuthRequest(ctx context.Context, realmID uuid.UUID, requestID string) error
}

func (h *Handler) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.flowStore == nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, "OIDC flow store unavailable")
		return
	}

	authReqID := sanitizeAuthRequestID(r.URL.Query().Get("authRequestID"))
	if authReqID == "" {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, "Missing authRequestID")
		return
	}

	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, authReqID)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, "Invalid or expired authorization request")
		return
	}

	var sess Session
	var sessValid bool
	if c, err := r.Cookie(UserSessionCookieName); err == nil && c.Value != "" {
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

	if err := h.flowStore.CompleteAuthRequest(r.Context(), rl.ID, req.ID, sess.UserID, sess.ID, sess.AuthTime, sess.AMR, sess.ACR, req.ClientRefID); err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, "Unable to complete authorization request")
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/authorize/callback?id="+url.QueryEscape(req.ID), http.StatusSeeOther)
}

func (h *Handler) handleConsentPage(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.flowStore == nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, "OIDC flow store unavailable")
		return
	}

	authReqID := sanitizeAuthRequestID(r.URL.Query().Get("authRequestID"))
	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, authReqID)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, "Invalid or expired authorization request")
		return
	}

	csrfCookie, _ := r.Cookie(AuthCSRFCookieName)
	csrfToken := ""
	if csrfCookie != nil {
		csrfToken = csrfCookie.Value
	} else {
		csrfToken, _ = h.ensureCSRFCookie(w, r, rl.Slug)
	}
	_ = sess

	data := h.basePageData(rl, msg, msg.ConsentTitle, false, csrfToken)
	data.AuthRequestID = req.ID
	data.ConsentClientName = req.ClientName
	data.ConsentScopes = req.Scopes
	h.render(w, http.StatusOK, "consent.html", data)
}

func (h *Handler) handleConsentSubmit(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, "Invalid CSRF token")
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, "Invalid form submission")
		return
	}

	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), rl.ID, authReqID)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, "Invalid or expired authorization request")
		return
	}

	if r.FormValue("decision") != "allow" {
		_ = h.flowStore.CancelAuthRequest(r.Context(), rl.ID, req.ID)
		redirectOIDCError(w, r, req.RedirectURI, "access_denied", req.State)
		return
	}

	if err := h.flowStore.SaveConsent(r.Context(), rl.ID, sess.UserID, req.ClientRefID, req.Scopes); err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, "Unable to save consent")
		return
	}
	if err := h.flowStore.CompleteAuthRequest(r.Context(), rl.ID, req.ID, sess.UserID, sess.ID, sess.AuthTime, sess.AMR, sess.ACR, req.ClientRefID); err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, "Unable to complete authorization request")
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
