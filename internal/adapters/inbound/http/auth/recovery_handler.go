package authhttp

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

// maxResetTokenLen bounds the raw token accepted from URLs and forms.
const maxResetTokenLen = 256

func (h *Handler) handleForgotPasswordPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyPublicRead,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.recoveryAvailable(rl) {
		data := h.basePageData(rl, msg, msg.ForgotUnavailableTitle, false, "")
		data.PasswordResetUnavailable = true
		data.AuthRequestID = queryAuthRequestID(r)
		h.render(w, r, http.StatusNotFound, "forgot_password.html", data)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.ForgotTitle, false, csrfToken)
	data.IdentifierPrompt = h.identifierPrompt(r.Context(), rl, msg)
	data.AuthRequestID = queryAuthRequestID(r)
	h.render(w, r, http.StatusOK, "forgot_password.html", data)
}

func (h *Handler) handleForgotPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if !h.recoveryAvailable(rl) {
		http.NotFound(w, r)
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, nil) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}
	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	identifier := r.FormValue("identifier")

	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.ForgotTitle, false, csrfToken)
	data.IdentifierPrompt = h.identifierPrompt(r.Context(), rl, msg)
	data.AuthRequestID = authReqID

	err := h.recovery.RequestPasswordReset(r.Context(), rl, identifier, h.clientIP(r), authReqID)
	if errors.Is(err, authentity.ErrRateLimited) {
		httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
		data.Error = msg.RateLimited
		data.PrefillIdentifier = identifier
		h.render(w, r, http.StatusTooManyRequests, "forgot_password.html", data)
		return
	}
	if errors.Is(err, authentity.ErrRateLimitUnavailable) {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.FormUnavailable)
		return
	}
	if err != nil {
		// The response must not reveal whether the identifier exists, so storage or queueing
		// failures get the same answer; they are logged for operators.
		slog.ErrorContext(r.Context(), "password reset request failed", "realm", rl.Slug, "error", err)
	}
	data.Info = msg.ForgotSent
	h.render(w, r, http.StatusOK, "forgot_password.html", data)
}

func (h *Handler) handleResetPasswordPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthRecoveryComplete,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.recoveryAvailable(rl) {
		h.renderError(w, r, rl, msg, http.StatusNotFound, msg.ResetInvalid)
		return
	}
	token := r.URL.Query().Get("token")
	if len(token) > maxResetTokenLen || !h.recovery.ResetTokenValid(r.Context(), rl, token) {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.ResetInvalid)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.ResetTitle, false, csrfToken)
	data.ResetToken = token
	data.AuthRequestID = queryAuthRequestID(r)
	data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
	h.render(w, r, http.StatusOK, "reset_password.html", data)
}

func (h *Handler) handleResetPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if !h.recoveryAvailable(rl) {
		http.NotFound(w, r)
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthRecoveryComplete,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.verifyFormCSRF(r, nil) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}
	token := r.FormValue("token")
	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	if len(token) > maxResetTokenLen {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.ResetInvalid)
		return
	}

	password := r.FormValue("new_password")
	if password != r.FormValue("confirm_password") {
		h.renderResetForm(w, r, rl, msg, token, authReqID, msg.PasswordMismatch)
		return
	}
	err := h.recovery.CompletePasswordReset(r.Context(), rl, token, password)
	switch {
	case errors.Is(err, authentity.ErrWeakPassword):
		h.renderResetForm(w, r, rl, msg, token, authReqID, msg.WeakPassword)
		return
	case err != nil:
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.ResetInvalid)
		return
	}

	// Every session ended with the reset, including one this browser may hold.
	h.clearRealmSessionCookies(w, rl.Slug)
	csrfToken := h.issueFreshCSRFCookie(w, rl.Slug)
	data := h.loginPageData(r, rl, msg, csrfToken, authReqID)
	data.Success = msg.ResetDone
	h.render(w, r, http.StatusOK, "login.html", data)
}

func (h *Handler) renderResetForm(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, msg authweb.Messages, token, authReqID, errText string) {
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.ResetTitle, false, csrfToken)
	data.ResetToken = token
	data.AuthRequestID = authReqID
	data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
	data.Error = errText
	h.render(w, r, http.StatusBadRequest, "reset_password.html", data)
}
