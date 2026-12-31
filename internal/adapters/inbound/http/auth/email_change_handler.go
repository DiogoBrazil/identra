package authhttp

import (
	"context"
	"errors"
	"fmt"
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
	if errors.Is(err, authentity.ErrSessionInvalid) {
		h.clearRealmSessionCookies(w, rl.Slug)
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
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

// handleAccountEmailVerify mails a new confirmation link to the current address of a signed-in user.
// Only realms that sign in with another attribute have signed-in users with an unverified e-mail.
func (h *Handler) handleAccountEmailVerify(w http.ResponseWriter, r *http.Request) {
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
	if !h.canSendVerification(rl) {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", msg.EmailChangeUnavailableNote, "", nil)
		return
	}
	if err := h.verify.ResendForUser(r.Context(), rl, user.ID, h.clientIP(r), ""); err != nil {
		status := h.applyAccountErrorStatus(w, err)
		if status == http.StatusOK {
			slog.ErrorContext(r.Context(), "verification e-mail resend failed", "realm", rl.Slug, "error", err)
		}
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", emailChangeError(msg, err), "", nil, "", status)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=verification_sent", http.StatusSeeOther)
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

// emailChangeSide describes the confirmation page of one address: the new one proves that the user
// controls it, the current one approves leaving it.
type emailChangeSide struct {
	template string
	title    func(authweb.Messages) string
	inspect  func(context.Context, realmentity.Realm, string) (authentity.EmailChangePreview, error)
	confirm  func(context.Context, realmentity.Realm, string, *uuid.UUID) (authentity.EmailChangeResult, error)
	// partialNotice is the Account notice used when the other address still has to confirm.
	partialNotice string
}

func (h *Handler) newEmailSide() emailChangeSide {
	return emailChangeSide{
		template:      "verify_email_change.html",
		title:         func(m authweb.Messages) string { return m.VerifyEmailChangeTitle },
		inspect:       h.emailChange.InspectConfirmToken,
		confirm:       h.emailChange.CompleteChange,
		partialNotice: "email_confirmed_new",
	}
}

func (h *Handler) currentEmailSide() emailChangeSide {
	return emailChangeSide{
		template:      "approve_email_change.html",
		title:         func(m authweb.Messages) string { return m.ApproveEmailChangeTitle },
		inspect:       h.emailChange.InspectApproveToken,
		confirm:       h.emailChange.ApproveChange,
		partialNotice: "email_confirmed_current",
	}
}

func (h *Handler) handleVerifyEmailChangePage(w http.ResponseWriter, r *http.Request) {
	h.emailChangeConfirmPage(w, r, h.newEmailSide)
}

func (h *Handler) handleVerifyEmailChangeSubmit(w http.ResponseWriter, r *http.Request) {
	h.emailChangeConfirmSubmit(w, r, h.newEmailSide)
}

func (h *Handler) handleApproveEmailChangePage(w http.ResponseWriter, r *http.Request) {
	h.emailChangeConfirmPage(w, r, h.currentEmailSide)
}

func (h *Handler) handleApproveEmailChangeSubmit(w http.ResponseWriter, r *http.Request) {
	h.emailChangeConfirmSubmit(w, r, h.currentEmailSide)
}

// emailChangeConfirmPage renders a read-only confirmation form so mail scanners prefetching GET URLs
// never consume the single-use token.
func (h *Handler) emailChangeConfirmPage(w http.ResponseWriter, r *http.Request, sideOf func() emailChangeSide) {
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
	if h.emailChange == nil || !authentity.HasAccountEmail(rl) {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.VerifyEmailChangeInvalid)
		return
	}
	side := sideOf()
	token := r.URL.Query().Get("token")
	preview, err := side.inspect(r.Context(), rl, token)
	if err != nil {
		h.renderEmailChangeLinkError(w, r, rl, msg, err, msg.VerifyEmailChangeInvalid)
		return
	}
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, side.title(msg), false, csrfToken)
	data.ResetToken = token
	data.EmailChangePreview = &emailChangePreviewView{
		OldEmail: preview.OldEmail,
		NewEmail: preview.NewEmail,
	}
	h.render(w, r, http.StatusOK, side.template, data)
}

func (h *Handler) emailChangeConfirmSubmit(w http.ResponseWriter, r *http.Request, sideOf func() emailChangeSide) {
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

	side := sideOf()
	var callerSessionID *uuid.UUID
	var callerUserID uuid.UUID
	if c, err := r.Cookie(sessioncookie.UserSessionCookieName); err == nil && c.Value != "" {
		if sess, u, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value); err == nil {
			id := sess.ID
			callerSessionID = &id
			callerUserID = u.ID
		}
	}

	res, err := side.confirm(r.Context(), rl, r.FormValue("token"), callerSessionID)
	if err != nil {
		h.renderEmailChangeLinkError(w, r, rl, msg, err, msg.VerifyEmailChangeInvalid)
		return
	}
	accountURL := "/realms/" + url.PathEscape(rl.Slug) + "/account?tab=profile&notice="

	if !res.Completed {
		// Nothing changed yet, so a signed-in owner goes back to the pending request.
		if callerUserID == res.UserID {
			http.Redirect(w, r, accountURL+side.partialNotice, http.StatusSeeOther)
			return
		}
		h.renderLoginSuccess(w, r, rl, msg, accountNoticeMessage(side.partialNotice, msg))
		return
	}

	// Only redirect straight into Account when the caller holds the preserved reauthenticated session.
	if res.PreservedSession && callerUserID == res.UserID {
		http.Redirect(w, r, accountURL+"email_changed", http.StatusSeeOther)
		return
	}

	// If the browser had another session of this user, it was just revoked; clear stale cookies.
	if callerUserID == res.UserID && !res.SessionsKept {
		h.clearRealmSessionCookies(w, rl.Slug)
	}
	if res.SessionsKept {
		h.renderLoginSuccess(w, r, rl, msg, msg.EmailChangeConfirmedSuccess)
		return
	}
	h.renderLoginSuccess(w, r, rl, msg, msg.VerifyEmailChangeDoneLogin)
}

func (h *Handler) renderLoginSuccess(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, msg authweb.Messages, text string) {
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.loginPageData(r, rl, msg, csrfToken, "")
	data.Success = text
	h.render(w, r, http.StatusOK, "login.html", data)
}

// renderEmailChangeLinkError tells a spent link apart from a change the realm no longer allows and from
// a temporary failure, after which the same link still works.
func (h *Handler) renderEmailChangeLinkError(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, msg authweb.Messages, err error, invalidText string) {
	switch {
	case errors.Is(err, authentity.ErrActionTokenInvalid):
		h.renderError(w, r, rl, msg, http.StatusBadRequest, invalidText)
	case errors.Is(err, identityentity.ErrDuplicateAttribute):
		h.renderError(w, r, rl, msg, http.StatusConflict, msg.EmailChangeDuplicateError)
	case errors.Is(err, authentity.ErrEmailChangeNotEditable), errors.Is(err, authentity.ErrEmailChangeUnavailable),
		errors.Is(err, identityentity.ErrInvalidUserAttributes), errors.Is(err, identityentity.ErrProfileTooLarge):
		h.renderError(w, r, rl, msg, http.StatusConflict, msg.EmailChangeNoLongerAllowed)
	default:
		slog.ErrorContext(r.Context(), "e-mail change link failed", "realm", rl.Slug, "error", err)
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.EmailChangeTemporaryError)
	}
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
		h.renderEmailChangeLinkError(w, r, rl, msg, err, msg.CancelEmailChangeInvalid)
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
		h.renderEmailChangeLinkError(w, r, rl, msg, err, msg.CancelEmailChangeInvalid)
		return
	}
	h.renderLoginSuccess(w, r, rl, msg, msg.CancelEmailChangeDone)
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
		return msg.CurrentPasswordIncorrect
	case errors.Is(err, authentity.ErrMFACodeReused):
		return msg.MFACodeReused
	case errors.Is(err, authentity.ErrInvalidMFACode), errors.Is(err, authentity.ErrInvalidRecovery):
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

func formatProfileDuplicateError(msg authweb.Messages, err error) string {
	var dup *identityentity.DuplicateAttributeError
	if errors.As(err, &dup) {
		label := dup.AttributeLabel
		if label == "" {
			label = dup.AttributeName
		}
		if label != "" && msg.ProfileDuplicateFieldError != "" {
			return fmt.Sprintf(msg.ProfileDuplicateFieldError, label)
		}
	}
	return msg.ProfileDuplicateError
}

func formatAttributeValidationError(msg authweb.Messages, err error, fallback string) string {
	var ve *identityentity.AttributeValidationError
	if !errors.As(err, &ve) {
		return fallback
	}
	label := ve.DisplayLabel()
	if label == "" {
		return fallback
	}
	switch ve.Code {
	case identityentity.ValidationRequired:
		return fmt.Sprintf(msg.AttrErrRequired, label)
	case identityentity.ValidationInvalidEmail:
		return fmt.Sprintf(msg.AttrErrInvalidEmail, label)
	case identityentity.ValidationInvalidCPF:
		return fmt.Sprintf(msg.AttrErrInvalidCPF, label)
	case identityentity.ValidationInvalidCNPJ:
		return fmt.Sprintf(msg.AttrErrInvalidCNPJ, label)
	case identityentity.ValidationInvalidPhone:
		return fmt.Sprintf(msg.AttrErrInvalidPhone, label)
	case identityentity.ValidationInvalidDate:
		return fmt.Sprintf(msg.AttrErrInvalidDate, label)
	case identityentity.ValidationInvalidDateTime:
		return fmt.Sprintf(msg.AttrErrInvalidDateTime, label)
	case identityentity.ValidationInvalidInteger:
		return fmt.Sprintf(msg.AttrErrInvalidInteger, label)
	case identityentity.ValidationInvalidNumber:
		return fmt.Sprintf(msg.AttrErrInvalidNumber, label)
	case identityentity.ValidationInvalidEnum:
		return fmt.Sprintf(msg.AttrErrInvalidEnum, label)
	case identityentity.ValidationMinLength:
		if ve.Limit != "" {
			return fmt.Sprintf(msg.AttrErrMinLength, label, ve.Limit)
		}
	case identityentity.ValidationMaxLength:
		if ve.Limit != "" {
			return fmt.Sprintf(msg.AttrErrMaxLength, label, ve.Limit)
		}
	case identityentity.ValidationMinValue:
		if ve.Limit != "" {
			return fmt.Sprintf(msg.AttrErrMinValue, label, ve.Limit)
		}
	case identityentity.ValidationMaxValue:
		if ve.Limit != "" {
			return fmt.Sprintf(msg.AttrErrMaxValue, label, ve.Limit)
		}
	case identityentity.ValidationPattern:
		return fmt.Sprintf(msg.AttrErrPattern, label)
	}
	return fallback
}

func profileUpdateError(msg authweb.Messages, err error) string {
	switch {
	case errors.Is(err, identityentity.ErrDuplicateAttribute):
		return formatProfileDuplicateError(msg, err)
	case errors.Is(err, identityentity.ErrUserConflict):
		return msg.ProfileConflictError
	case errors.Is(err, identityentity.ErrAttributeNotEditable), errors.Is(err, identityentity.ErrEmailChangeRequiresVerification):
		return msg.ProfileNotEditableError
	case errors.Is(err, identityentity.ErrProfileTooLarge):
		return msg.AttrErrProfileTooLarge
	case errors.Is(err, identityentity.ErrInvalidUserAttributes):
		return formatAttributeValidationError(msg, err, msg.ProfileValidationError)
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
