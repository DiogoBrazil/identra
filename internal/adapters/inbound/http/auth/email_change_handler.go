package authhttp

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

func (h *Handler) handleAccountEmailChangeRequest(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTabState(w, r, rl, sess, user, "profile", msg.InvalidForm, "", nil, "email")
		return
	}
	if h.emailChange == nil {
		h.renderAccountWithTabState(w, r, rl, sess, user, "profile", msg.EmailChangeUnavailableNote, "", nil, "email")
		return
	}

	newEmail := strings.TrimSpace(r.PostFormValue("new_email"))
	currentPassword := r.PostFormValue("current_password")
	mfaCode := strings.TrimSpace(r.PostFormValue("code"))

	_, err := h.emailChange.RequestChange(r.Context(), rl, sess, user, newEmail, currentPassword, mfaCode, h.clientIP(r))
	if err != nil {
		status := h.applyAccountErrorStatus(w, err)
		errText := emailChangeError(msg, err)
		if status == http.StatusOK && !isExpectedEmailChangeUserError(err) {
			slog.ErrorContext(r.Context(), "e-mail change request failed", "realm", rl.Slug, "error", err)
		}
		h.renderAccountWithEmailError(w, r, rl, sess, user, newEmail, errText, status)
		return
	}

	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=email_requested", http.StatusSeeOther)
}

func (h *Handler) handleAccountEmailChangeResend(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if h.emailChange == nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", msg.EmailChangeUnavailableNote, "", nil)
		return
	}
	if _, err := h.emailChange.ResendPending(r.Context(), rl, user.ID, h.clientIP(r)); err != nil {
		status := h.applyAccountErrorStatus(w, err)
		if status == http.StatusOK && !isExpectedEmailChangeUserError(err) {
			slog.ErrorContext(r.Context(), "e-mail change resend failed", "realm", rl.Slug, "error", err)
		}
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", emailChangeError(msg, err), "", nil, "", status)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=email_resent", http.StatusSeeOther)
}

func (h *Handler) handleAccountEmailChangeCancel(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if h.emailChange == nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", msg.EmailChangeUnavailableNote, "", nil)
		return
	}
	if err := h.emailChange.CancelPending(r.Context(), rl, user.ID); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", emailChangeError(msg, err), "", nil)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=email_cancelled", http.StatusSeeOther)
}

// handleVerifyEmailChangePage renders a read-only confirmation form so mail scanners prefetching
// GET URLs never consume the single-use e-mail change token.
func (h *Handler) handleVerifyEmailChangePage(w http.ResponseWriter, r *http.Request) {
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
	if h.emailChange == nil || !authentity.EmailVerificationRequired(rl) {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyEmailChangeInvalid)
		return
	}
	token := r.URL.Query().Get("token")
	preview, err := h.emailChange.InspectConfirmToken(r.Context(), rl, token)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyEmailChangeInvalid)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.VerifyEmailChangeTitle, false, csrfToken)
	data.ResetToken = token
	data.EmailChangePreview = &emailChangePreviewView{
		OldEmail: preview.OldEmail,
		NewEmail: preview.NewEmail,
	}
	h.render(w, r, http.StatusOK, "verify_email_change.html", data)
}

func (h *Handler) handleVerifyEmailChangeSubmit(w http.ResponseWriter, r *http.Request) {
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
	if h.emailChange == nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyEmailChangeInvalid)
		return
	}

	token := r.FormValue("token")
	var callerSessionID *uuid.UUID
	var callerUserID uuid.UUID
	if c, err := r.Cookie(sessioncookie.UserSessionCookieName); err == nil && c.Value != "" {
		if sess, u, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value); err == nil {
			id := sess.ID
			callerSessionID = &id
			callerUserID = u.ID
		}
	}

	res, err := h.emailChange.CompleteChange(r.Context(), rl, token, callerSessionID)
	if err != nil {
		switch {
		case errors.Is(err, identityentity.ErrDuplicateAttribute):
			h.renderError(w, r, rl, msg, http.StatusConflict, msg.EmailChangeDuplicateError)
		case errors.Is(err, authentity.ErrActionTokenInvalid):
			h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyEmailChangeInvalid)
		default:
			slog.ErrorContext(r.Context(), "e-mail change completion failed", "realm", rl.Slug, "error", err)
			h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyEmailChangeInvalid)
		}
		return
	}

	// Only redirect straight into Account when the caller holds the preserved reauthenticated session.
	if res.PreservedSession && callerUserID == res.UserID {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=email_changed", http.StatusSeeOther)
		return
	}

	// If the browser had another session of this user, it was just revoked; clear stale cookies.
	if callerUserID == res.UserID {
		h.clearRealmSessionCookies(w, rl.Slug)
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.loginPageData(r, rl, msg, csrfToken, "")
	data.Success = msg.VerifyEmailChangeDoneLogin
	h.render(w, r, http.StatusOK, "login.html", data)
}

// handleCancelEmailChangePage renders a read-only veto confirmation screen for the old-email link.
func (h *Handler) handleCancelEmailChangePage(w http.ResponseWriter, r *http.Request) {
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
	if h.emailChange == nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.CancelEmailChangeInvalid)
		return
	}
	token := r.URL.Query().Get("token")
	preview, err := h.emailChange.InspectCancelToken(r.Context(), rl, token)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.CancelEmailChangeInvalid)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.CancelEmailChangeTitle, false, csrfToken)
	data.ResetToken = token
	data.EmailChangePreview = &emailChangePreviewView{
		OldEmail: preview.OldEmail,
		NewEmail: preview.NewEmail,
	}
	h.render(w, r, http.StatusOK, "cancel_email_change.html", data)
}

func (h *Handler) handleCancelEmailChangeSubmit(w http.ResponseWriter, r *http.Request) {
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
	if h.emailChange == nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.CancelEmailChangeInvalid)
		return
	}
	token := r.FormValue("token")
	if err := h.emailChange.CancelByToken(r.Context(), rl, token); err != nil {
		if !errors.Is(err, authentity.ErrActionTokenInvalid) {
			slog.ErrorContext(r.Context(), "e-mail change veto failed", "realm", rl.Slug, "error", err)
		}
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.CancelEmailChangeInvalid)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.loginPageData(r, rl, msg, csrfToken, "")
	data.Success = msg.CancelEmailChangeDone
	h.render(w, r, http.StatusOK, "login.html", data)
}

func isExpectedEmailChangeUserError(err error) bool {
	return errors.Is(err, authentity.ErrInvalidCredentials) ||
		errors.Is(err, authentity.ErrInvalidMFACode) ||
		errors.Is(err, authentity.ErrMFACodeReused) ||
		errors.Is(err, authentity.ErrInvalidRecovery) ||
		errors.Is(err, authentity.ErrRateLimited) ||
		errors.Is(err, authentity.ErrRateLimitUnavailable) ||
		errors.Is(err, authentity.ErrEmailChangeSameAddress) ||
		errors.Is(err, authentity.ErrEmailChangeNotEditable) ||
		errors.Is(err, authentity.ErrEmailChangeUnavailable) ||
		errors.Is(err, authentity.ErrEmailChangeNoPending) ||
		errors.Is(err, authentity.ErrEmailChangeCooldown) ||
		errors.Is(err, identityentity.ErrDuplicateAttribute) ||
		errors.Is(err, identityentity.ErrInvalidUserAttributes)
}

func emailChangeError(msg authweb.Messages, err error) string {
	switch {
	case errors.Is(err, authentity.ErrRateLimited):
		return msg.RateLimited
	case errors.Is(err, authentity.ErrRateLimitUnavailable):
		return msg.FormUnavailable
	case errors.Is(err, authentity.ErrInvalidCredentials):
		return msg.InvalidCredentials
	case errors.Is(err, authentity.ErrInvalidMFACode), errors.Is(err, authentity.ErrMFACodeReused), errors.Is(err, authentity.ErrInvalidRecovery):
		return msg.MFAInvalidCode
	case errors.Is(err, authentity.ErrEmailChangeSameAddress):
		return msg.EmailChangeSameError
	case errors.Is(err, identityentity.ErrDuplicateAttribute):
		return msg.EmailChangeDuplicateError
	case errors.Is(err, identityentity.ErrInvalidUserAttributes):
		return msg.EmailChangeInvalidError
	case errors.Is(err, authentity.ErrEmailChangeCooldown):
		return msg.EmailChangeCooldownError
	case errors.Is(err, authentity.ErrEmailChangeNotEditable):
		return msg.EmailChangeNotEditableError
	case errors.Is(err, authentity.ErrEmailChangeUnavailable):
		return msg.EmailChangeUnavailableNote
	case errors.Is(err, authentity.ErrEmailChangeNoPending):
		return msg.EmailChangeNoPendingError
	default:
		return msg.EmailChangeDeliveryError
	}
}

func profileUpdateError(msg authweb.Messages, err error) string {
	switch {
	case errors.Is(err, identityentity.ErrDuplicateAttribute):
		return msg.ProfileDuplicateError
	case errors.Is(err, identityentity.ErrUserConflict):
		return msg.ProfileConflictError
	case errors.Is(err, identityentity.ErrAttributeNotEditable), errors.Is(err, identityentity.ErrEmailChangeRequiresVerification):
		return msg.ProfileNotEditableError
	case errors.Is(err, identityentity.ErrInvalidUserAttributes), errors.Is(err, identityentity.ErrProfileTooLarge):
		return msg.ProfileValidationError
	default:
		return msg.ProfileValidationError
	}
}

func (h *Handler) renderAccountWithEmailError(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, sess authentity.Session, user identityentity.User, newEmail, errMsg string, status int) {
	if status <= 0 {
		status = http.StatusOK
	}
	h.renderAccountPage(w, r, rl, sess, user, accountRenderOpts{
		Tab:                 "profile",
		ErrMsg:              errMsg,
		OpenMFAAction:       "email",
		EmailChangeNewValue: newEmail,
		Status:              status,
	})
}

// Keep unused import check satisfied if httpapi is only used in other handlers.
var _ = httpapi.SetRetryAfter
