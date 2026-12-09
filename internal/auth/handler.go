package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

var (
	hexColorRe  = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	authReqIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// RealmReader loads realm configuration by immutable slug.
type RealmReader interface {
	GetBySlug(ctx context.Context, slug string) (realm.Realm, error)
}

// Handler serves SSR authentication, registration, and account management pages under /realms/{slug}/...
type Handler struct {
	authSvc        *Service
	identitySvc    *identity.Service
	realms         RealmReader
	flowStore      AuthFlowStore
	recovery       *RecoveryService
	verify         *VerificationService
	mfaSvc         *MFAService
	mfaCookieKey   []byte
	templates      map[string]*template.Template
	staticHandler  http.Handler
	cookieSecure   bool
	trustedProxies []netip.Prefix
}

// NewHandler constructs an SSR auth Handler using embedded HTML templates and CSS.
func NewHandler(
	authSvc *Service,
	identitySvc *identity.Service,
	realms RealmReader,
	cookieSecure bool,
	trustedProxies []netip.Prefix,
) (*Handler, error) {
	tmpls, err := authweb.ParseTemplates()
	if err != nil {
		return nil, fmt.Errorf("parse auth SSR templates: %w", err)
	}
	return &Handler{
		authSvc:        authSvc,
		identitySvc:    identitySvc,
		realms:         realms,
		mfaCookieKey:   generateFallbackCookieKey(),
		templates:      tmpls,
		staticHandler:  http.FileServer(http.FS(authweb.StaticFS())),
		cookieSecure:   cookieSecure,
		trustedProxies: trustedProxies,
	}, nil
}

// SetAuthFlowStore attaches the OIDC auth-request and consent store for SSO flows.
func (h *Handler) SetAuthFlowStore(store AuthFlowStore) {
	h.flowStore = store
}

// SetVerificationService enables e-mail verification pages and the resend action.
func (h *Handler) SetVerificationService(svc *VerificationService) {
	h.verify = svc
}

// SetRecoveryService enables the self-service password reset pages.
func (h *Handler) SetRecoveryService(svc *RecoveryService) {
	h.recovery = svc
}

// SetMFAService enables TOTP MFA login challenges, mandatory onboarding, and self-service 2FA management.
func (h *Handler) SetMFAService(svc *MFAService, cookieKey []byte) {
	h.mfaSvc = svc
	if len(cookieKey) >= 32 {
		h.mfaCookieKey = cookieKey
	}
}

// RegisterRoutes mounts SSR authentication routes on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /realms/{slug}", h.handleRealmRoot)
	mux.HandleFunc("GET /realms/{slug}/", h.handleRealmRoot)
	mux.HandleFunc("GET /realms/{slug}/static/{file...}", h.handleStatic)
	mux.HandleFunc("GET /realms/{slug}/login", h.handleLoginPage)
	mux.HandleFunc("POST /realms/{slug}/login", h.handleLoginSubmit)
	mux.HandleFunc("GET /realms/{slug}/mfa", h.handleMFAChallengePage)
	mux.HandleFunc("POST /realms/{slug}/mfa", h.handleMFAChallengeSubmit)
	mux.HandleFunc("GET /realms/{slug}/mfa/setup", h.handleMFASetupPage)
	mux.HandleFunc("GET /realms/{slug}/mfa/setup/qr", h.handleMFASetupQR)
	mux.HandleFunc("POST /realms/{slug}/mfa/setup", h.handleMFASetupSubmit)
	mux.HandleFunc("GET /realms/{slug}/register", h.handleRegisterPage)
	mux.HandleFunc("POST /realms/{slug}/register", h.handleRegisterSubmit)
	mux.HandleFunc("GET /realms/{slug}/account", h.handleAccountPage)
	mux.HandleFunc("POST /realms/{slug}/account/profile", h.handleAccountProfile)
	mux.HandleFunc("POST /realms/{slug}/account/password", h.handleAccountPassword)
	mux.HandleFunc("POST /realms/{slug}/account/mfa/enroll", h.handleAccountMFAEnroll)
	mux.HandleFunc("GET /realms/{slug}/account/mfa/qr", h.handleAccountMFAQR)
	mux.HandleFunc("POST /realms/{slug}/account/mfa/confirm", h.handleAccountMFAConfirm)
	mux.HandleFunc("POST /realms/{slug}/account/mfa/disable", h.handleAccountMFADisable)
	mux.HandleFunc("POST /realms/{slug}/account/sessions/{session_id}/revoke", h.handleRevokeSession)
	mux.HandleFunc("POST /realms/{slug}/account/sessions/revoke-all", h.handleRevokeAllSessions)
	mux.HandleFunc("GET /realms/{slug}/forgot-password", h.handleForgotPasswordPage)
	mux.HandleFunc("POST /realms/{slug}/forgot-password", h.handleForgotPasswordSubmit)
	mux.HandleFunc("GET /realms/{slug}/reset-password", h.handleResetPasswordPage)
	mux.HandleFunc("POST /realms/{slug}/reset-password", h.handleResetPasswordSubmit)
	mux.HandleFunc("GET /realms/{slug}/verify-email", h.handleVerifyEmailPage)
	mux.HandleFunc("POST /realms/{slug}/verify-email", h.handleVerifyEmailSubmit)
	mux.HandleFunc("POST /realms/{slug}/verify-email/resend", h.handleVerifyEmailResend)
	mux.HandleFunc("POST /realms/{slug}/account/logout", h.handleLogout)
	mux.HandleFunc("GET /realms/{slug}/oidc/login", h.handleOIDCLogin)
	mux.HandleFunc("GET /realms/{slug}/consent", h.handleConsentPage)
	mux.HandleFunc("POST /realms/{slug}/consent", h.handleConsentSubmit)
}

// IsAuthUIPath reports whether path under /realms/{slug}/ belongs to the SSR auth UI.
func IsAuthUIPath(path string) bool {
	if !strings.HasPrefix(path, "/realms/") {
		return false
	}
	trimmed := strings.TrimPrefix(path, "/realms/")
	if trimmed == "" {
		return false
	}
	idx := strings.IndexByte(trimmed, '/')
	if idx < 0 {
		return true
	}
	if idx == 0 {
		return false
	}
	sub := trimmed[idx:]
	return sub == "/" ||
		sub == "/login" ||
		sub == "/register" ||
		sub == "/account" ||
		sub == "/oidc/login" ||
		sub == "/consent" ||
		sub == "/forgot-password" ||
		sub == "/reset-password" ||
		sub == "/verify-email" ||
		sub == "/verify-email/resend" ||
		sub == "/mfa" ||
		strings.HasPrefix(sub, "/mfa/") ||
		strings.HasPrefix(sub, "/account/") ||
		strings.HasPrefix(sub, "/static/")
}

func (h *Handler) handleRealmRoot(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if c, err := r.Cookie(UserSessionCookieName); err == nil && c.Value != "" {
		if _, _, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value); err == nil {
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account", http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
}

func (h *Handler) handleStatic(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	switch file {
	case "auth.css":
		data, err := fs.ReadFile(authweb.StaticFS(), "auth.css")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(data)
	case "theme.css":
		rl, ok := h.resolveActiveRealm(w, r)
		if !ok {
			return
		}
		var vars []string
		if p := safeHexCSS(rl.Theme.PrimaryColor); p != "" {
			vars = append(vars, "--brand-accent: "+string(p)+";")
		}
		if a := accessibleActionColor(rl.Theme.PrimaryColor); a != "" {
			vars = append(vars, "--primary: "+string(a)+";")
		}
		if bg := safeHexCSS(rl.Theme.BackgroundColor); bg != "" {
			vars = append(vars, "--bg: "+string(bg)+";")
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if len(vars) > 0 {
			_, _ = w.Write([]byte(":root {\n  " + strings.Join(vars, "\n  ") + "\n}\n"))
		}
	case "logo":
		rl, ok := h.resolveActiveRealm(w, r)
		if !ok {
			return
		}
		if err := rl.Theme.Validate(); err != nil || rl.Theme.LogoBase64 == "" {
			http.NotFound(w, r)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(rl.Theme.LogoBase64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", rl.Theme.LogoMIME)
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(raw)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) resolveActiveRealm(w http.ResponseWriter, r *http.Request) (realm.Realm, bool) {
	slug := r.PathValue("slug")
	rl, err := h.realms.GetBySlug(r.Context(), slug)
	if err != nil || rl.Status != realm.StatusActive {
		http.NotFound(w, r)
		return realm.Realm{}, false
	}
	return rl, true
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	csrfToken, err := h.ensureCSRFCookie(w, r, rl.Slug)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
		return
	}

	authReqID := queryAuthRequestID(r)
	data := h.loginPageData(r, rl, msg, csrfToken, authReqID)
	h.render(w, http.StatusOK, "login.html", data)
}

func (h *Handler) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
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

	identifier := r.FormValue("identifier")
	password := r.FormValue("password")
	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))

	res, err := h.authSvc.AuthenticatePassword(r.Context(), rl, identifier, password, h.clientIP(r), r.UserAgent())
	if err != nil {
		if errors.Is(err, ErrMFARequired) && h.mfaSvc != nil && res.User.ID != uuid.Nil {
			h.issueMFAChallengeCookie(w, rl, res.User.ID, mfaPurposeVerify, authReqID)
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/mfa", http.StatusSeeOther)
			return
		}
		if errors.Is(err, ErrMFASetupRequired) && h.mfaSvc != nil && res.User.ID != uuid.Nil {
			h.issueMFAChallengeCookie(w, rl, res.User.ID, mfaPurposeSetup, authReqID)
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/mfa/setup", http.StatusSeeOther)
			return
		}
		csrfToken, _ := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.loginPageData(r, rl, msg, csrfToken, authReqID)
		data.PrefillIdentifier = identifier
		if errors.Is(err, ErrEmailNotVerified) && res.User.ID != uuid.Nil {
			// The password was proven: a short-lived signed cookie lets this browser ask for a new link.
			data.Error = msg.EmailNotVerified
			if h.verify.CanSend(rl) {
				h.issueMFAChallengeCookie(w, rl, res.User.ID, mfaPurposeVerifyEmail, authReqID)
				data.EmailUnverified = true
			}
			h.render(w, http.StatusForbidden, "login.html", data)
			return
		}

		status := http.StatusUnauthorized
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
			data.Error = msg.RateLimited
		} else {
			data.Error = msg.InvalidCredentials
		}
		h.render(w, status, "login.html", data)
		return
	}

	h.setRealmSessionCookies(w, rl, res.RawSessionToken, res.RawCSRFToken)

	h.redirectAfterAuthentication(w, r, rl, authReqID)
}

func (h *Handler) loginPageData(r *http.Request, rl realm.Realm, msg authweb.Messages, csrfToken, authReqID string) pageData {
	data := h.basePageData(rl, msg, msg.SignInTitle, false, csrfToken)
	data.IdentifierPrompt = h.identifierPrompt(r.Context(), rl, msg)
	data.AuthRequestID = authReqID
	data.SelfRegistrationEnabled = h.selfRegistrationAvailable(rl)
	data.PasswordResetAvailable = h.recovery.Available(rl)
	return data
}

// redirectAfterAuthentication resumes the pending OIDC authorization request, so the user returns
// to the client application; without one the user lands on the account page.
func (h *Handler) redirectAfterAuthentication(w http.ResponseWriter, r *http.Request, rl realm.Realm, authReqID string) {
	if authReqID != "" {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/oidc/login?authRequestID="+url.QueryEscape(authReqID), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account", http.StatusSeeOther)
}

// queryAuthRequestID reads the pending authorization request ID from either spelling.
func queryAuthRequestID(r *http.Request) string {
	if id := sanitizeAuthRequestID(r.URL.Query().Get("authRequestID")); id != "" {
		return id
	}
	return sanitizeAuthRequestID(r.URL.Query().Get("auth_request_id"))
}

func (h *Handler) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.selfRegistrationAvailable(rl) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.RegistrationDisabled)
		return
	}

	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.RegistrationGeneric)
		return
	}

	csrfToken, err := h.ensureCSRFCookie(w, r, rl.Slug)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
		return
	}

	data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
	data.Fields = buildSchemaFields(sv.Definition, nil, true)
	data.PasswordMinLength = effectiveMinPasswordLength(rl)
	data.AuthRequestID = queryAuthRequestID(r)
	h.render(w, http.StatusOK, "register.html", data)
}

func (h *Handler) handleRegisterSubmit(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.selfRegistrationAvailable(rl) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.RegistrationDisabled)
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

	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.RegistrationGeneric)
		return
	}

	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))
	attrs, err := parseSchemaFormAttributes(sv.Definition, r, false)
	if err != nil {
		csrfToken, _ := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
		data.Fields = buildSchemaFields(sv.Definition, attrs, true)
		data.PasswordMinLength = effectiveMinPasswordLength(rl)
		data.AuthRequestID = authReqID
		data.Error = msg.RegistrationGeneric
		h.render(w, http.StatusBadRequest, "register.html", data)
		return
	}

	created, err := h.authSvc.RegisterSelf(r.Context(), rl, attrs, h.clientIP(r), authReqID)
	if err != nil && created.ID != uuid.Nil {
		// The account exists but the e-mail could not be queued; "forgot password" or a later
		// sign-in attempt can still deliver a link, so the user gets the same confirmation page.
		slog.ErrorContext(r.Context(), "verification e-mail after self-registration failed", "realm", rl.Slug, "error", err)
		err = nil
	}
	if err != nil {
		csrfToken, _ := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
		data.Fields = buildSchemaFields(sv.Definition, attrs, true)
		data.PasswordMinLength = effectiveMinPasswordLength(rl)
		data.AuthRequestID = authReqID

		status := http.StatusBadRequest
		switch {
		case errors.Is(err, ErrRateLimited):
			status = http.StatusTooManyRequests
			data.Error = msg.RateLimited
		default:
			// Anti-enumeration: ErrDuplicateAttribute and schema validation return the same generic error.
			data.Error = msg.RegistrationGeneric
		}
		h.render(w, status, "register.html", data)
		return
	}

	data := h.basePageData(rl, msg, msg.VerifySentTitle, false, "")
	data.VerifySent = true
	data.AuthRequestID = authReqID
	h.render(w, http.StatusOK, "verify_email.html", data)
}

// reverifyChangedEmail clears the verification when the user changed the realm e-mail attribute
// and sends a link to the new address. The next sign-in requires that link.
func (h *Handler) reverifyChangedEmail(r *http.Request, rl realm.Realm, before, after identity.User) identity.User {
	attr := rl.Settings.RecoveryEmailAttribute
	if !EmailVerificationRequired(rl) || !after.EmailVerified() || !identity.EmailChanged(before, after, attr) {
		return after
	}
	ctx := r.Context()
	cleared, err := h.identitySvc.SetEmailVerified(ctx, rl.ID, "user", &after.ID, after.ID, false)
	if err != nil {
		slog.ErrorContext(ctx, "clear e-mail verification after change failed", "realm", rl.Slug, "error", err)
		return after
	}
	if identity.EmailAddress(cleared, attr) != "" && h.verify.CanSend(rl) {
		if err := h.verify.SendVerification(ctx, rl, cleared, "user", &cleared.ID, ""); err != nil {
			slog.ErrorContext(ctx, "verification e-mail after change failed", "realm", rl.Slug, "error", err)
		}
	}
	return cleared
}

// selfRegistrationAvailable reports whether the realm accepts sign-ups: enabled by the realm and
// able to e-mail the verification link that sets the first password.
func (h *Handler) selfRegistrationAvailable(rl realm.Realm) bool {
	return rl.Settings.SelfRegistrationEnabled && h.verify.CanSend(rl)
}

func (h *Handler) handleAccountPage(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	tab := sanitizeAccountTab(r.URL.Query().Get("tab"))
	h.renderAccountWithTab(w, r, rl, sess, user, tab, "", "", nil)
}

func (h *Handler) handleAccountProfile(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", msg.InvalidForm, "", nil)
		return
	}

	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	if err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", msg.SchemaUnavailable, "", nil)
		return
	}

	patch, err := parseSchemaFormAttributes(sv.Definition, r, true)
	if err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", err.Error(), "", nil)
		return
	}

	ver, _ := strconv.Atoi(r.FormValue("version"))
	if ver <= 0 {
		ver = user.Version
	}

	updated, err := h.identitySvc.UpdateUserProfile(r.Context(), rl.ID, "user", &user.ID, user.ID, ver, patch, true)
	if err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", err.Error(), "", nil)
		return
	}
	updated = h.reverifyChangedEmail(r, rl, user, updated)
	h.renderAccountWithTab(w, r, rl, sess, updated, "profile", "", msg.SuccessSaved, nil)
}

func (h *Handler) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "security", msg.InvalidForm, "", nil)
		return
	}

	newPW := r.FormValue("new_password")
	if r.Form.Has("confirm_password") && newPW != r.FormValue("confirm_password") {
		h.renderAccountWithTab(w, r, rl, sess, user, "security", msg.PasswordMismatch, "", nil)
		return
	}

	err := h.authSvc.ChangePassword(r.Context(), rl, sess, r.FormValue("current_password"), newPW)
	if err != nil {
		errMsg := msg.InvalidCredentials
		if errors.Is(err, ErrWeakPassword) {
			errMsg = msg.WeakPassword
		}
		h.renderAccountWithTab(w, r, rl, sess, user, "security", errMsg, "", nil)
		return
	}
	h.renderAccountWithTab(w, r, rl, sess, user, "security", "", msg.SuccessPassword, nil)
}

func (h *Handler) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	targetID, err := uuid.Parse(r.PathValue("session_id"))
	if err != nil {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=sessions", http.StatusSeeOther)
		return
	}
	_ = h.authSvc.RevokeUserSession(r.Context(), rl, sess.UserID, targetID)
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=sessions", http.StatusSeeOther)
}

// handleRevokeAllSessions signs the user out of every device, including this browser.
func (h *Handler) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if err := h.authSvc.RevokeAllSessions(r.Context(), rl, sess.UserID, "user", &sess.UserID); err != nil {
		h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
		return
	}
	h.clearRealmSessionCookies(w, rl.Slug)
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	rl, sess, _, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	_ = h.authSvc.LogoutSession(r.Context(), rl, sess)
	h.clearRealmSessionCookies(w, rl.Slug)
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
}

func (h *Handler) requireUserSession(w http.ResponseWriter, r *http.Request) (realm.Realm, Session, identity.User, bool) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return realm.Realm{}, Session{}, identity.User{}, false
	}
	c, err := r.Cookie(UserSessionCookieName)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return realm.Realm{}, Session{}, identity.User{}, false
	}
	sess, user, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value)
	if err != nil {
		h.clearRealmSessionCookies(w, rl.Slug)
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return realm.Realm{}, Session{}, identity.User{}, false
	}
	return rl, sess, user, true
}

func sanitizeAccountTab(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "security", "mfa", "sessions":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "profile"
	}
}

func (h *Handler) renderAccountWithTab(w http.ResponseWriter, r *http.Request, rl realm.Realm, sess Session, user identity.User, tab, errMsg, successMsg string, freshCodes []string) {
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	sv, _ := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	sessions, _ := h.authSvc.ListUserSessions(r.Context(), rl.ID, user.ID)

	csrfCookie, _ := r.Cookie(AuthCSRFCookieName)
	csrfToken := ""
	if csrfCookie != nil {
		csrfToken = csrfCookie.Value
	}

	data := h.basePageData(rl, msg, msg.AccountTitle, true, csrfToken)
	data.IsAccountPortal = true
	data.ActiveTab = sanitizeAccountTab(tab)
	data.UserVersion = user.Version
	data.PasswordMinLength = effectiveMinPasswordLength(rl)
	data.Fields = buildSchemaFields(sv.Definition, user.Attributes, false)
	data.DisplayName, data.PrimaryIdentifier, data.AvatarInitials = deriveAccountIdentity(sv.Definition, user)
	data.MFAPolicyRequired = rl.Settings.MFAPolicy == "required"
	data.FreshRecoveryCodes = freshCodes
	data.Error = errMsg
	data.Success = successMsg

	if h.mfaSvc != nil {
		data.MFAAvailable = true
		if st, err := h.mfaSvc.Status(r.Context(), rl.ID, user.ID); err == nil {
			data.MFAEnabled = st.Enabled
			data.MFAPending = st.Pending
			data.MFARecoveryRemaining = st.RemainingRecoveryCodes
			if st.Pending {
				if enroll, err := h.mfaSvc.PendingEnrollment(r.Context(), rl, user.ID, h.accountNameForMFA(r.Context(), rl, user.ID)); err == nil {
					data.MFAManualSecret = enroll.Secret
					data.MFAQRURL = "/realms/" + url.PathEscape(rl.Slug) + "/account/mfa/qr"
				}
			}
		}
	}

	for _, s := range sessions {
		amrLabel := msg.SessionMethodPassword
		if slices.Contains(s.AMR, "otp") {
			amrLabel = msg.SessionMethodMFA
		}
		data.Sessions = append(data.Sessions, sessionView{
			ID:            s.ID.String(),
			IDShort:       s.ID.String()[:8],
			AuthTime:      s.AuthTime.UTC().Format("2006-01-02 15:04 UTC"),
			ExpiresAt:     s.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"),
			IdleExpiresAt: s.IdleExpiresAt.UTC().Format("2006-01-02 15:04 UTC"),
			AMRLabel:      amrLabel,
			Current:       s.ID == sess.ID,
		})
	}
	data.SessionCount = len(data.Sessions)
	h.render(w, http.StatusOK, "account.html", data)
}

func (h *Handler) setRealmSessionCookies(w http.ResponseWriter, rl realm.Realm, rawSess, rawCSRF string) {
	path := "/realms/" + rl.Slug
	absTTL := int(effectiveSessionTTL(rl).Seconds())
	http.SetCookie(w, &http.Cookie{
		Name:     UserSessionCookieName,
		Value:    rawSess,
		Path:     path,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   absTTL,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     AuthCSRFCookieName,
		Value:    rawCSRF,
		Path:     path,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   absTTL,
	})
}

func (h *Handler) clearRealmSessionCookies(w http.ResponseWriter, slug string) {
	ClearSessionCookies(w, slug, h.cookieSecure)
}

func (h *Handler) ensureCSRFCookie(w http.ResponseWriter, r *http.Request, slug string) (string, error) {
	if c, err := r.Cookie(AuthCSRFCookieName); err == nil && len(c.Value) >= 32 {
		return c.Value, nil
	}
	raw, _, err := generateTokenPair()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     AuthCSRFCookieName,
		Value:    raw,
		Path:     "/realms/" + slug,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
	return raw, nil
}

func (h *Handler) verifyFormCSRF(r *http.Request, expectedHash []byte) bool {
	if secFetch := r.Header.Get("Sec-Fetch-Site"); secFetch != "" && secFetch != "same-origin" && secFetch != "none" {
		return false
	}
	formToken := r.FormValue("_csrf")
	if formToken == "" {
		return false
	}
	if len(expectedHash) > 0 {
		return subtle.ConstantTimeCompare(hashBytes(formToken), expectedHash) == 1
	}
	c, err := r.Cookie(AuthCSRFCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(formToken), []byte(c.Value)) == 1
}

func (h *Handler) identifierPrompt(ctx context.Context, rl realm.Realm, msg authweb.Messages) string {
	sv, err := h.identitySvc.GetPublishedSchema(ctx, rl.ID)
	if err != nil {
		return msg.IdentifierLabel
	}
	var labels []string
	for _, a := range sv.Definition.Attributes {
		if a.LoginIdentifier {
			labels = append(labels, a.Label)
		}
	}
	if len(labels) == 0 {
		return msg.IdentifierLabel
	}
	return strings.Join(labels, " / ")
}

type pageData struct {
	Msg                      authweb.Messages
	PageTitle                string
	RealmSlug                string
	RealmName                string
	HasCustomTheme           bool
	HasLogo                  bool
	Wide                     bool
	IsAccountPortal          bool
	ActiveTab                string
	DisplayName              string
	PrimaryIdentifier        string
	AvatarInitials           string
	SessionCount             int
	CSRFToken                string
	AuthRequestID            string
	PrefillIdentifier        string
	IdentifierPrompt         string
	SelfRegistrationEnabled  bool
	PasswordResetAvailable   bool
	PasswordResetUnavailable bool
	ResetToken               string
	Info                     string
	PasswordMinLength        int
	UserVersion              int
	Fields                   []fieldView
	Sessions                 []sessionView
	MFAAvailable             bool
	MFAEnabled               bool
	MFAPending               bool
	MFAPolicyRequired        bool
	MFAManualSecret          string
	MFAQRURL                 string
	FreshRecoveryCodes       []string
	MFARecoveryRemaining     int
	MFAContinueURL           string
	ConsentClientName        string
	ConsentScopes            []string
	Error                    string
	Success                  string
	EmailUnverified          bool
	VerifySent               bool
	VerifyNeedsPassword      bool
}

type fieldView struct {
	Name         string
	Label        string
	Description  string
	InputType    string
	Required     bool
	Editable     bool
	Autocomplete string
	Value        string
	BoolValue    bool
	Options      []string
}

type sessionView struct {
	ID            string
	IDShort       string
	AuthTime      string
	ExpiresAt     string
	IdleExpiresAt string
	AMRLabel      string
	Current       bool
}

func (h *Handler) basePageData(rl realm.Realm, msg authweb.Messages, title string, wide bool, csrfToken string) pageData {
	hasTheme := safeHexCSS(rl.Theme.PrimaryColor) != "" || safeHexCSS(rl.Theme.BackgroundColor) != ""
	hasLogo := rl.Theme.LogoBase64 != "" && rl.Theme.Validate() == nil
	return pageData{
		Msg:            msg,
		PageTitle:      title,
		RealmSlug:      rl.Slug,
		RealmName:      rl.DisplayName,
		HasCustomTheme: hasTheme,
		HasLogo:        hasLogo,
		Wide:           wide,
		CSRFToken:      csrfToken,
	}
}

func (h *Handler) render(w http.ResponseWriter, status int, name string, data pageData) {
	tmpl, ok := h.templates[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; img-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	w.WriteHeader(status)
	_ = tmpl.ExecuteTemplate(w, "layout.html", data)
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, rl realm.Realm, msg authweb.Messages, status int, errText string) {
	data := h.basePageData(rl, msg, msg.ErrorTitle, false, "")
	data.PasswordResetAvailable = h.recovery.Available(rl)
	data.Error = errText
	h.render(w, status, "error.html", data)
}

func (h *Handler) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err == nil && isTrustedProxy(addr, h.trustedProxies) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if parsed, err := netip.ParseAddr(first); err == nil {
				return parsed.String()
			}
		}
		if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
			if parsed, err := netip.ParseAddr(xrip); err == nil {
				return parsed.String()
			}
		}
	}
	return host
}

func isTrustedProxy(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func buildSchemaFields(def identity.SchemaDefinition, values map[string]any, forRegistration bool) []fieldView {
	fields := make([]fieldView, 0, len(def.Attributes))
	for _, attr := range def.Attributes {
		if !forRegistration && !attr.VisibleToUser {
			continue
		}
		if forRegistration && !attr.OnRegistration() {
			continue
		}
		if attr.Type == identity.TypeArray {
			continue
		}
		fv := fieldView{
			Name:        attr.Name,
			Label:       attr.Label,
			Description: attr.Description,
			Required:    attr.Required,
			Editable:    forRegistration || attr.EditableByUser,
		}
		switch attr.Type {
		case identity.TypeEmail:
			fv.InputType = "email"
			fv.Autocomplete = "email"
		case identity.TypePhone:
			fv.InputType = "tel"
			fv.Autocomplete = "tel"
		case identity.TypeDate:
			fv.InputType = "date"
		case identity.TypeInteger, identity.TypeDecimal:
			fv.InputType = "number"
		case identity.TypeBoolean:
			fv.InputType = "checkbox"
		case identity.TypeEnum:
			fv.InputType = "select"
			fv.Options = attr.Validation.EnumOptions
		default:
			fv.InputType = "text"
			if attr.Name == "name" {
				fv.Autocomplete = "name"
			}
		}
		if values != nil {
			if raw, ok := values[attr.Name]; ok && raw != nil {
				if b, isBool := raw.(bool); isBool {
					fv.BoolValue = b
				} else {
					fv.Value = fmt.Sprint(raw)
				}
			}
		}
		fields = append(fields, fv)
	}
	return fields
}

func parseSchemaFormAttributes(def identity.SchemaDefinition, r *http.Request, onlyEditable bool) (map[string]any, error) {
	attrs := make(map[string]any)
	for _, attr := range def.Attributes {
		if onlyEditable && !attr.EditableByUser {
			continue
		}
		if !onlyEditable && !attr.OnRegistration() {
			continue
		}
		if attr.Type == identity.TypeArray {
			continue
		}
		key := "attr_" + attr.Name
		if attr.Type == identity.TypeBoolean {
			attrs[attr.Name] = r.FormValue(key) == "true"
			continue
		}
		raw := strings.TrimSpace(r.FormValue(key))
		if raw == "" {
			continue
		}
		switch attr.Type {
		case identity.TypeInteger:
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid integer for %s", attr.Name)
			}
			attrs[attr.Name] = v
		case identity.TypeDecimal:
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid number for %s", attr.Name)
			}
			attrs[attr.Name] = v
		default:
			attrs[attr.Name] = raw
		}
	}
	return attrs, nil
}

func safeHexCSS(raw string) template.CSS {
	if hexColorRe.MatchString(raw) {
		return template.CSS(raw)
	}
	return ""
}

// accessibleActionColor keeps custom colors that meet AA against white text.
func accessibleActionColor(raw string) template.CSS {
	color := safeHexCSS(raw)
	if color == "" {
		return ""
	}
	var luminance float64
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		channel, _ := strconv.ParseUint(raw[1+2*i:3+2*i], 16, 8)
		value := float64(channel) / 255
		if value <= 0.04045 {
			value /= 12.92
		} else {
			value = math.Pow((value+0.055)/1.055, 2.4)
		}
		luminance += weight * value
	}
	if 1.05/(luminance+0.05) < 4.5 {
		return ""
	}
	return color
}

func sanitizeAuthRequestID(raw string) string {
	raw = strings.TrimSpace(raw)
	if authReqIDRe.MatchString(raw) {
		return raw
	}
	return ""
}
