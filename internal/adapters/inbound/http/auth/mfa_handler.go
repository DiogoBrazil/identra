package authhttp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

const mfaChallengeTTL = 10 * time.Minute

type mfaChallengePurpose string

const (
	mfaPurposeVerify mfaChallengePurpose = "verify"
	mfaPurposeSetup  mfaChallengePurpose = "setup"
	// mfaPurposeVerifyEmail lets a browser that proved the password request a new verification link.
	mfaPurposeVerifyEmail mfaChallengePurpose = "verify_email"
)

type mfaChallengeState struct {
	UserID        uuid.UUID
	AuthRequestID string
}

// mfaChallengeFields is the number of "|"-separated fields of a signed challenge payload:
// realm, user, purpose, expiry, credential binding and the authorization request, which comes last
// because it is the only free-form one.
const mfaChallengeFields = 6

func generateFallbackCookieKey() []byte {
	buf := make([]byte, 32)
	rand.Read(buf)
	return buf
}

// issueMFAChallengeCookie signs a short-lived challenge bound to the user's current password
// credential, so a password change or reset voids challenges issued before it. It reports false when
// the binding cannot be read, and then sets no cookie.
func (h *Handler) issueMFAChallengeCookie(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, userID uuid.UUID, purpose mfaChallengePurpose, authReqID string) bool {
	binding, err := h.authSvc.ChallengeBinding(r.Context(), rl.ID, userID)
	if err != nil {
		return false
	}
	exp := time.Now().UTC().Add(mfaChallengeTTL).Unix()
	payload := strings.Join([]string{
		rl.ID.String(),
		userID.String(),
		string(purpose),
		strconv.FormatInt(exp, 10),
		binding,
		authReqID,
	}, "|")
	mac := hmac.New(sha256.New, h.mfaCookieKey)
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	val := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(sig)

	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.MFAChallengeCookieName,
		Value:    val,
		Path:     "/realms/" + rl.Slug,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(mfaChallengeTTL.Seconds()),
	})
	return true
}

func (h *Handler) clearMFAChallengeCookie(w http.ResponseWriter, slug string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.MFAChallengeCookieName,
		Value:    "",
		Path:     "/realms/" + slug,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (h *Handler) readMFAChallengeCookie(r *http.Request, rl realmentity.Realm, expectedPurpose mfaChallengePurpose) (mfaChallengeState, bool) {
	c, err := r.Cookie(sessioncookie.MFAChallengeCookieName)
	if err != nil || c.Value == "" {
		return mfaChallengeState{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return mfaChallengeState{}, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return mfaChallengeState{}, false
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return mfaChallengeState{}, false
	}
	mac := hmac.New(sha256.New, h.mfaCookieKey)
	mac.Write(payloadBytes)
	if !hmac.Equal(sigBytes, mac.Sum(nil)) {
		return mfaChallengeState{}, false
	}

	fields := strings.SplitN(string(payloadBytes), "|", mfaChallengeFields)
	if len(fields) != mfaChallengeFields {
		return mfaChallengeState{}, false
	}
	realmID, err := uuid.Parse(fields[0])
	if err != nil || realmID != rl.ID {
		return mfaChallengeState{}, false
	}
	userID, err := uuid.Parse(fields[1])
	if err != nil {
		return mfaChallengeState{}, false
	}
	purpose := mfaChallengePurpose(fields[2])
	if purpose != expectedPurpose {
		return mfaChallengeState{}, false
	}
	expUnix, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil || time.Now().UTC().Unix() > expUnix {
		return mfaChallengeState{}, false
	}
	// The password proven to obtain this challenge must still be the user's password.
	current, err := h.authSvc.ChallengeBinding(r.Context(), realmID, userID)
	if err != nil || !hmac.Equal([]byte(current), []byte(fields[4])) {
		return mfaChallengeState{}, false
	}
	return mfaChallengeState{
		UserID:        userID,
		AuthRequestID: sanitizeAuthRequestID(fields[5]),
	}, true
}

// readSetupChallenge reads a first-enrollment challenge. Once the user has an active factor such a
// challenge proves nothing (it was obtained with the password alone), so it is refused and cleared:
// replacing an active factor goes through the account portal, which demands the current one.
func (h *Handler) readSetupChallenge(w http.ResponseWriter, r *http.Request, rl realmentity.Realm) (mfaChallengeState, bool) {
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeSetup)
	if !valid {
		return mfaChallengeState{}, false
	}
	status, err := h.mfaSvc.Status(r.Context(), rl.ID, st.UserID)
	if err != nil || status.Enabled {
		h.clearMFAChallengeCookie(w, rl.Slug)
		return mfaChallengeState{}, false
	}
	return st, true
}

// accountMFAError maps a failed factor change in the account portal to the message shown.
func accountMFAError(msg authweb.Messages, err error) string {
	switch {
	case errors.Is(err, authentity.ErrRateLimited):
		return msg.RateLimited
	case errors.Is(err, authentity.ErrMFACodeReused):
		return msg.MFACodeReused
	case errors.Is(err, authentity.ErrInvalidCredentials):
		return msg.CurrentPasswordIncorrect
	case errors.Is(err, authentity.ErrInvalidMFACode), errors.Is(err, authentity.ErrInvalidRecovery), errors.Is(err, authentity.ErrMFANotConfigured):
		return msg.MFAInvalidCode
	case errors.Is(err, authentity.ErrMFAPolicyRequired):
		return msg.MFAPolicyRequired
	default:
		return msg.FormUnavailable
	}
}

// accountNameForMFA returns the account label shown in authenticator apps for userID.
func (h *Handler) accountNameForMFA(ctx context.Context, rl realmentity.Realm, userID uuid.UUID) string {
	u, err := h.identitySvc.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return userID.String()
	}
	return h.accountNameForUser(ctx, rl, u)
}

func (h *Handler) accountNameForUser(ctx context.Context, rl realmentity.Realm, u identityentity.User) string {
	var def identityentity.SchemaDefinition
	if sv, err := h.identitySvc.GetPublishedSchema(ctx, rl.ID); err == nil {
		def = sv.Definition
	}
	return accountNameFrom(def, u)
}

// accountNameFrom is the user's primary login identifier, falling back to the user ID.
func accountNameFrom(def identityentity.SchemaDefinition, u identityentity.User) string {
	if _, id, _ := deriveAccountIdentity(def, u); id != "" {
		return id
	}
	return u.ID.String()
}

func strFromAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// --- Login MFA verification (/realms/{slug}/mfa) ---

func (h *Handler) handleMFAChallengePage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if h.mfaSvc == nil {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeVerify)
	if !valid {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
	data := h.basePageData(rl, msg, msg.MFATitle, false, csrfToken)
	data.AuthRequestID = st.AuthRequestID
	h.render(w, r, http.StatusOK, "mfa.html", data)
}

func (h *Handler) handleMFAChallengeSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.mfaSvc == nil {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	if !h.verifyFormCSRF(r, nil) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeVerify)
	if !valid {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}

	code := strings.TrimSpace(r.PostFormValue("code"))
	authReqID := st.AuthRequestID
	if authReqID == "" {
		authReqID = sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	}

	err := h.mfaSvc.VerifySecondFactor(r.Context(), rl.ID, st.UserID, code)
	if errors.Is(err, authentity.ErrRateLimited) {
		// The attempt budget is spent: end this challenge so the next try costs a new password sign-in.
		h.clearMFAChallengeCookie(w, rl.Slug)
		httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
		h.renderError(w, r, rl, msg, http.StatusTooManyRequests, msg.RateLimited)
		return
	}
	if errors.Is(err, authentity.ErrRateLimitUnavailable) {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.FormUnavailable)
		return
	}
	if err != nil {
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.basePageData(rl, msg, msg.MFATitle, false, csrfToken)
		data.AuthRequestID = authReqID
		if errors.Is(err, authentity.ErrMFACodeReused) {
			data.Error = msg.MFACodeReused
		} else {
			data.Error = msg.MFAInvalidCode
		}
		h.render(w, r, http.StatusUnauthorized, "mfa.html", data)
		return
	}

	res, err := h.authSvc.CompleteMFALogin(r.Context(), rl, st.UserID, r.UserAgent())
	if err != nil {
		h.clearMFAChallengeCookie(w, rl.Slug)
		h.renderError(w, r, rl, msg, http.StatusUnauthorized, msg.InvalidCredentials)
		return
	}
	h.clearMFAChallengeCookie(w, rl.Slug)
	h.setRealmSessionCookies(w, rl, res.RawSessionToken, res.RawCSRFToken)
	h.redirectAfterAuthentication(w, r, rl, authReqID)
}

// --- Mandatory Login MFA onboarding (/realms/{slug}/mfa/setup) ---

func (h *Handler) handleMFASetupPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if h.mfaSvc == nil {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	st, valid := h.readSetupChallenge(w, r, rl)
	if !valid {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)

	accountName := h.accountNameForMFA(r.Context(), rl, st.UserID)
	enroll, err := h.mfaSvc.PendingEnrollment(r.Context(), rl, st.UserID, accountName)
	if err != nil {
		enroll, err = h.mfaSvc.EnrollTOTP(r.Context(), rl, st.UserID, accountName)
		if err != nil {
			h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
			return
		}
	}

	data := h.basePageData(rl, msg, msg.MFASetupTitle, false, csrfToken)
	data.AuthRequestID = st.AuthRequestID
	data.MFAManualSecret = enroll.Secret
	data.MFAQRURL = "/realms/" + url.PathEscape(rl.Slug) + "/mfa/setup/qr"
	h.render(w, r, http.StatusOK, "mfa_setup.html", data)
}

func (h *Handler) handleMFASetupQR(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if h.mfaSvc == nil {
		http.NotFound(w, r)
		return
	}
	st, valid := h.readSetupChallenge(w, r, rl)
	if !valid {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !h.checkRawRateLimit(w, r, rl.ID, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	h.serveEnrollmentQR(w, r, rl, st.UserID, h.accountNameForMFA(r.Context(), rl, st.UserID))
}

func (h *Handler) handleMFASetupSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if h.mfaSvc == nil {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	if !h.verifyFormCSRF(r, nil) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	st, valid := h.readSetupChallenge(w, r, rl)
	if !valid {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}

	code := strings.TrimSpace(r.PostFormValue("code"))
	// No session survives the activation: the one minted below is the first to have proved the factor.
	codes, err := h.mfaSvc.ConfirmTOTP(r.Context(), rl, st.UserID, code, nil)
	if errors.Is(err, authentity.ErrRateLimited) {
		h.clearMFAChallengeCookie(w, rl.Slug)
		httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
		h.renderError(w, r, rl, msg, http.StatusTooManyRequests, msg.RateLimited)
		return
	}
	if errors.Is(err, authentity.ErrRateLimitUnavailable) {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.FormUnavailable)
		return
	}
	if err != nil {
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		accountName := h.accountNameForMFA(r.Context(), rl, st.UserID)
		enroll, _ := h.mfaSvc.PendingEnrollment(r.Context(), rl, st.UserID, accountName)
		data := h.basePageData(rl, msg, msg.MFASetupTitle, false, csrfToken)
		data.AuthRequestID = st.AuthRequestID
		data.MFAManualSecret = enroll.Secret
		data.MFAQRURL = "/realms/" + url.PathEscape(rl.Slug) + "/mfa/setup/qr"
		data.Error = msg.MFAInvalidCode
		h.render(w, r, http.StatusBadRequest, "mfa_setup.html", data)
		return
	}

	// Mint the MFA-authenticated SSO session now and display the recovery codes once.
	res, err := h.authSvc.CompleteMFALogin(r.Context(), rl, st.UserID, r.UserAgent())
	if err != nil {
		h.clearMFAChallengeCookie(w, rl.Slug)
		h.renderError(w, r, rl, msg, http.StatusUnauthorized, msg.InvalidCredentials)
		return
	}
	h.clearMFAChallengeCookie(w, rl.Slug)
	h.setRealmSessionCookies(w, rl, res.RawSessionToken, res.RawCSRFToken)

	nextURL := "/realms/" + url.PathEscape(rl.Slug) + "/account"
	if st.AuthRequestID != "" {
		nextURL = "/realms/" + url.PathEscape(rl.Slug) + "/oidc/login?authRequestID=" + url.QueryEscape(st.AuthRequestID)
	}
	data := h.basePageData(rl, msg, msg.MFARecoveryCodesTitle, false, res.RawCSRFToken)
	data.FreshRecoveryCodes = codes
	data.MFAContinueURL = nextURL
	h.render(w, r, http.StatusOK, "mfa_setup.html", data)
}

// --- Authenticated Account 2FA endpoints (/realms/{slug}/account/mfa/*) ---

func (h *Handler) handleAccountMFAEnroll(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if h.mfaSvc == nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.InvalidForm, "", nil)
		return
	}
	accountName := h.accountNameForUser(r.Context(), rl, user)
	if err := h.authSvc.EnrollAccountTOTP(r.Context(), rl, user.ID, accountName, r.PostFormValue("current_password"), r.PostFormValue("code")); err != nil {
		openAction := ""
		if st, stErr := h.mfaSvc.Status(r.Context(), rl.ID, user.ID); stErr == nil && st.Enabled {
			openAction = "rotate"
		}
		status := h.applyAccountErrorStatus(w, err)
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "mfa", accountMFAError(msg, err), "", nil, openAction, status)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=mfa", http.StatusSeeOther)
}

func (h *Handler) handleAccountMFAQR(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	if !h.checkRawRateLimit(w, r, rl.ID, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if h.mfaSvc == nil {
		http.NotFound(w, r)
		return
	}
	h.serveEnrollmentQR(w, r, rl, user.ID, h.accountNameForUser(r.Context(), rl, user))
}

// serveEnrollmentQR renders the pending TOTP enrollment of userID as a no-store PNG QR code.
func (h *Handler) serveEnrollmentQR(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, userID uuid.UUID, accountName string) {
	enroll, err := h.mfaSvc.PendingEnrollment(r.Context(), rl, userID, accountName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	pngBytes, err := h.mfaSvc.RenderQRPNG(enroll.ProvisioningURI, 220)
	if err != nil {
		http.Error(w, "failed to render qr", http.StatusInternalServerError)
		return
	}
	serveNoStorePNG(w, pngBytes)
}

func (h *Handler) handleAccountMFAConfirm(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if h.mfaSvc == nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.InvalidForm, "", nil)
		return
	}
	// The session confirming the code stays; every other one is ended with its grants.
	codes, err := h.mfaSvc.ConfirmTOTP(r.Context(), rl, user.ID, strings.TrimSpace(r.PostFormValue("code")), &sess.ID)
	if errors.Is(err, authentity.ErrRateLimited) {
		status := h.applyAccountErrorStatus(w, err)
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "mfa", msg.RateLimited, "", nil, "", status)
		return
	}
	if errors.Is(err, authentity.ErrRateLimitUnavailable) {
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil, "", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.MFAInvalidCode, "", nil)
		return
	}
	h.renderAccountWithTab(w, r, rl, sess, user, "mfa", "", msg.MFAEnabledSuccess, codes)
}

func (h *Handler) handleAccountMFADisable(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if h.mfaSvc == nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.InvalidForm, "", nil)
		return
	}
	if err := h.authSvc.DisableAccountTOTP(r.Context(), rl, user.ID, r.PostFormValue("current_password"), r.PostFormValue("code")); err != nil {
		status := h.applyAccountErrorStatus(w, err)
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "mfa", accountMFAError(msg, err), "", nil, "disable", status)
		return
	}
	h.renderAccountWithTab(w, r, rl, sess, user, "mfa", "", msg.MFADisabledSuccess, nil)
}

func serveNoStorePNG(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func deriveAccountIdentity(def identityentity.SchemaDefinition, u identityentity.User) (displayName, primaryID, initials string) {
	for _, a := range def.Attributes {
		if a.Sensitive {
			continue
		}
		raw, ok := u.Attributes[a.Name]
		if !ok || raw == nil {
			continue
		}
		val := strings.TrimSpace(strFromAny(raw))
		if val == "" {
			continue
		}
		if primaryID == "" && a.LoginIdentifier {
			primaryID = val
		}
		if displayName == "" && !a.LoginIdentifier && (a.Type == identityentity.TypeString || a.Name == "name" || a.Name == "full_name") {
			displayName = val
		}
	}
	if primaryID == "" {
		if e, ok := u.Attributes["email"].(string); ok {
			primaryID = strings.TrimSpace(e)
		}
	}
	if displayName == "" {
		displayName = primaryID
	}
	if displayName == "" {
		displayName = u.ID.String()[:8]
	}
	parts := strings.Fields(displayName)
	runes := []rune(displayName)
	switch {
	case len(parts) >= 2:
		initials = strings.ToUpper(string([]rune(parts[0])[0]) + string([]rune(parts[len(parts)-1])[0]))
	case len(runes) >= 2:
		initials = strings.ToUpper(string(runes[:2]))
	default:
		initials = "ID"
	}
	return displayName, primaryID, initials
}
