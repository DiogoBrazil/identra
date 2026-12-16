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

// handleVerifyEmailPage renders the confirmation form for a pending link. Opening the link never
// consumes it: mail scanners prefetch URLs, so confirmation always needs a POST from the page.
func (h *Handler) handleVerifyEmailPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthVerifyComplete,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if h.verify == nil || !authentity.EmailVerificationRequired(rl) {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyInvalid)
		return
	}
	token := r.URL.Query().Get("token")
	needsPassword, err := h.verify.InspectToken(r.Context(), rl, token)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyInvalid)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	h.renderVerifyForm(w, r, rl, msg, csrfToken, token, queryAuthRequestID(r), needsPassword, "", http.StatusOK)
}

func (h *Handler) handleVerifyEmailSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthVerifyComplete,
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
	if h.verify == nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyInvalid)
		return
	}
	token := r.FormValue("token")
	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	needsPassword, err := h.verify.InspectToken(r.Context(), rl, token)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyInvalid)
		return
	}

	password := r.FormValue("new_password")
	if needsPassword && password != r.FormValue("confirm_password") {
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		h.renderVerifyForm(w, r, rl, msg, csrfToken, token, authReqID, needsPassword, msg.PasswordMismatch, http.StatusBadRequest)
		return
	}
	err = h.verify.CompleteVerification(r.Context(), rl, token, password)
	switch {
	case errors.Is(err, authentity.ErrWeakPassword):
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		h.renderVerifyForm(w, r, rl, msg, csrfToken, token, authReqID, needsPassword, msg.WeakPassword, http.StatusBadRequest)
		return
	case err != nil:
		if !errors.Is(err, authentity.ErrActionTokenInvalid) {
			slog.ErrorContext(r.Context(), "e-mail verification failed", "realm", rl.Slug, "error", err)
		}
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyInvalid)
		return
	}

	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.loginPageData(r, rl, msg, csrfToken, authReqID)
	data.Success = msg.VerifyDone
	h.render(w, r, http.StatusOK, "login.html", data)
}

// handleVerifyEmailResend sends a new link to the user who just proved the password on the login
// page (identified by the signed challenge cookie). The answer is the same whatever happens.
func (h *Handler) handleVerifyEmailResend(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, nil) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeVerifyEmail)
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.loginPageData(r, rl, msg, csrfToken, st.AuthRequestID)
	if !valid || h.verify == nil {
		h.render(w, r, http.StatusOK, "login.html", data)
		return
	}
	h.clearMFAChallengeCookie(w, rl.Slug)

	err := h.verify.ResendForUser(r.Context(), rl, st.UserID, h.clientIP(r), st.AuthRequestID)
	if errors.Is(err, authentity.ErrRateLimited) {
		httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
		data.Error = msg.RateLimited
		h.render(w, r, http.StatusTooManyRequests, "login.html", data)
		return
	}
	if errors.Is(err, authentity.ErrRateLimitUnavailable) {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.FormUnavailable)
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "verification e-mail resend failed", "realm", rl.Slug, "error", err)
	}
	data.Success = msg.VerifyResent
	h.render(w, r, http.StatusOK, "login.html", data)
}

func (h *Handler) renderVerifyForm(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, msg authweb.Messages, csrfToken, token, authReqID string, needsPassword bool, errText string, status int) {
	data := h.basePageData(rl, msg, msg.VerifyTitle, false, csrfToken)
	data.ResetToken = token
	data.AuthRequestID = authReqID
	data.VerifyNeedsPassword = needsPassword
	data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
	data.Error = errText
	h.render(w, r, status, "verify_email.html", data)
}
