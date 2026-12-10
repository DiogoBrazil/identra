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

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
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
	RealmID       uuid.UUID
	UserID        uuid.UUID
	Purpose       mfaChallengePurpose
	AuthRequestID string
	ExpiresAt     int64
}

func generateFallbackCookieKey() []byte {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return buf
}

func (h *Handler) issueMFAChallengeCookie(w http.ResponseWriter, rl realmentity.Realm, userID uuid.UUID, purpose mfaChallengePurpose, authReqID string) {
	exp := time.Now().UTC().Add(mfaChallengeTTL).Unix()
	payload := strings.Join([]string{
		rl.ID.String(),
		userID.String(),
		string(purpose),
		strconv.FormatInt(exp, 10),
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

	fields := strings.SplitN(string(payloadBytes), "|", 5)
	if len(fields) != 5 {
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
	return mfaChallengeState{
		RealmID:       realmID,
		UserID:        userID,
		Purpose:       purpose,
		AuthRequestID: sanitizeAuthRequestID(fields[4]),
		ExpiresAt:     expUnix,
	}, true
}

func (h *Handler) accountNameForMFA(ctx context.Context, rl realmentity.Realm, userID uuid.UUID) string {
	u, err := h.identitySvc.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return userID.String()
	}
	if sv, err := h.identitySvc.GetPublishedSchema(ctx, rl.ID); err == nil {
		for _, a := range sv.Definition.Attributes {
			if a.LoginIdentifier && !a.Sensitive {
				if v, ok := u.Attributes[a.Name]; ok && v != nil {
					if s := strings.TrimSpace(strFromAny(v)); s != "" {
						return s
					}
				}
			}
		}
	}
	if e, ok := u.Attributes["email"].(string); ok && strings.TrimSpace(e) != "" {
		return strings.TrimSpace(e)
	}
	return userID.String()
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
	csrfToken, err := h.ensureCSRFCookie(w, r, rl.Slug)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
		return
	}
	data := h.basePageData(rl, msg, msg.MFATitle, false, csrfToken)
	data.AuthRequestID = st.AuthRequestID
	h.render(w, http.StatusOK, "mfa.html", data)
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

	code := strings.TrimSpace(r.FormValue("code"))
	authReqID := st.AuthRequestID
	if authReqID == "" {
		authReqID = sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	}

	var err error
	if isSixDigits(code) {
		err = h.mfaSvc.VerifyTOTP(r.Context(), rl.ID, st.UserID, code)
	} else {
		err = h.mfaSvc.ConsumeRecoveryCode(r.Context(), rl.ID, st.UserID, code)
	}
	if errors.Is(err, authentity.ErrRateLimited) {
		// The attempt budget is spent: end this challenge so the next try costs a new password sign-in.
		h.clearMFAChallengeCookie(w, rl.Slug)
		h.renderError(w, r, rl, msg, http.StatusTooManyRequests, msg.RateLimited)
		return
	}
	if err != nil {
		csrfToken, _ := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.basePageData(rl, msg, msg.MFATitle, false, csrfToken)
		data.AuthRequestID = authReqID
		if errors.Is(err, authentity.ErrMFACodeReused) {
			data.Error = msg.MFACodeReused
		} else {
			data.Error = msg.MFAInvalidCode
		}
		h.render(w, http.StatusUnauthorized, "mfa.html", data)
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
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeSetup)
	if !valid {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	csrfToken, err := h.ensureCSRFCookie(w, r, rl.Slug)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
		return
	}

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
	h.render(w, http.StatusOK, "mfa_setup.html", data)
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
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeSetup)
	if !valid {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	accountName := h.accountNameForMFA(r.Context(), rl, st.UserID)
	enroll, err := h.mfaSvc.PendingEnrollment(r.Context(), rl, st.UserID, accountName)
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
	st, valid := h.readMFAChallengeCookie(r, rl, mfaPurposeSetup)
	if !valid {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	codes, err := h.mfaSvc.ConfirmTOTP(r.Context(), rl, st.UserID, code)
	if errors.Is(err, authentity.ErrRateLimited) {
		h.clearMFAChallengeCookie(w, rl.Slug)
		h.renderError(w, r, rl, msg, http.StatusTooManyRequests, msg.RateLimited)
		return
	}
	if err != nil {
		csrfToken, _ := h.ensureCSRFCookie(w, r, rl.Slug)
		accountName := h.accountNameForMFA(r.Context(), rl, st.UserID)
		enroll, _ := h.mfaSvc.PendingEnrollment(r.Context(), rl, st.UserID, accountName)
		data := h.basePageData(rl, msg, msg.MFASetupTitle, false, csrfToken)
		data.AuthRequestID = st.AuthRequestID
		data.MFAManualSecret = enroll.Secret
		data.MFAQRURL = "/realms/" + url.PathEscape(rl.Slug) + "/mfa/setup/qr"
		data.Error = msg.MFAInvalidCode
		h.render(w, http.StatusBadRequest, "mfa_setup.html", data)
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
	h.render(w, http.StatusOK, "mfa_setup.html", data)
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
	// Changing the device of an active factor is as sensitive as disabling it: prove the password.
	if st, err := h.mfaSvc.Status(r.Context(), rl.ID, user.ID); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil)
		return
	} else if st.Enabled {
		if err := r.ParseForm(); err != nil {
			h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.InvalidForm, "", nil)
			return
		}
		if err := h.authSvc.VerifyCurrentPassword(r.Context(), rl, user.ID, r.FormValue("current_password")); err != nil {
			h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.InvalidCredentials, "", nil)
			return
		}
	}
	accountName := h.accountNameForMFA(r.Context(), rl, user.ID)
	if _, err := h.mfaSvc.EnrollTOTP(r.Context(), rl, user.ID, accountName); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=mfa", http.StatusSeeOther)
}

func (h *Handler) handleAccountMFAQR(w http.ResponseWriter, r *http.Request) {
	rl, _, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	if h.mfaSvc == nil {
		http.NotFound(w, r)
		return
	}
	accountName := h.accountNameForMFA(r.Context(), rl, user.ID)
	enroll, err := h.mfaSvc.PendingEnrollment(r.Context(), rl, user.ID, accountName)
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
	codes, err := h.mfaSvc.ConfirmTOTP(r.Context(), rl, user.ID, strings.TrimSpace(r.FormValue("code")))
	if errors.Is(err, authentity.ErrRateLimited) {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.RateLimited, "", nil)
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
	if rl.Settings.MFAPolicy == "required" {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.MFAPolicyRequired, "", nil)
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
	if err := h.authSvc.VerifyCurrentPassword(r.Context(), rl, user.ID, r.FormValue("current_password")); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.InvalidCredentials, "", nil)
		return
	}
	if err := h.mfaSvc.DisableTOTP(r.Context(), rl, user.ID); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "mfa", msg.FormUnavailable, "", nil)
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

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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
	switch {
	case len(parts) >= 2:
		initials = strings.ToUpper(string([]rune(parts[0])[0]) + string([]rune(parts[len(parts)-1])[0]))
	case len(displayName) >= 2:
		initials = strings.ToUpper(string([]rune(displayName)[:2]))
	default:
		initials = "ID"
	}
	return displayName, primaryID, initials
}
