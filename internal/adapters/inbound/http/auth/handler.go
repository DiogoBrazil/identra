// Package authhttp implements the inbound HTTP adapter for SSR authentication,
// self-registration, MFA, password recovery, e-mail verification, account portal,
// and OIDC login/consent pages under /realms/{slug}/...
package authhttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	authweb "github.com/DiogoBrazil/identra/web/auth"
)

var (
	hexColorRe  = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	authReqIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// Deps groups explicit dependencies for the SSR auth HTTP Handler.
type Deps struct {
	Auth        inbound.AuthUseCase
	Identity    inbound.IdentityUseCase
	UserAvatars inbound.UserAvatarUseCase
	Realms      inbound.RealmReader
	// Logos serves custom realm logos; nil serves none (pages show the default mark).
	Logos     inbound.RealmLogoReader
	FlowStore outbound.AuthFlowStore
	// Clients validates a post_logout_redirect_uri against a client's registration before its origin
	// is reflected into the logout-confirmation CSP form-action. Optional; nil keeps prior behavior.
	Clients        inbound.ClientUseCase
	Recovery       inbound.RecoveryUseCase
	Verification   inbound.VerificationUseCase
	EmailChange    inbound.EmailChangeUseCase
	MFA            inbound.MFAUseCase
	RateLimiter    outbound.RateLimiter
	MFACookieKey   []byte
	CookieSecure   bool
	TrustedProxies []netip.Prefix
}

// Handler serves SSR authentication, registration, and account management pages under /realms/{slug}/...
type Handler struct {
	// authCSS, authJS, and themeInitJS are the embedded static assets, read once; nil when missing.
	authCSS     []byte
	authJS      []byte
	themeInitJS []byte
	// cssVersion, jsVersion, and themeInitJSVersion are content digests used to bust the browser cache on deploys.
	cssVersion         string
	jsVersion          string
	themeInitJSVersion string
	logoMark           []byte
	authSvc            inbound.AuthUseCase
	identitySvc        inbound.IdentityUseCase
	userAvatars        inbound.UserAvatarUseCase
	realms             inbound.RealmReader
	logos              inbound.RealmLogoReader
	flowStore          outbound.AuthFlowStore
	clients            inbound.ClientUseCase
	recovery           inbound.RecoveryUseCase
	verify             inbound.VerificationUseCase
	emailChange        inbound.EmailChangeUseCase
	mfaSvc             inbound.MFAUseCase
	rateLimiter        outbound.RateLimiter
	mfaCookieKey       []byte
	templates          map[string]*template.Template
	staticHandler      http.Handler
	cookieSecure       bool
	trustedProxies     []netip.Prefix
}

// NewHandler constructs an SSR auth Handler using embedded HTML templates and CSS.
func NewHandler(deps Deps) (*Handler, error) {
	tmpls, err := authweb.ParseTemplates()
	if err != nil {
		return nil, fmt.Errorf("parse auth SSR templates: %w", err)
	}
	mfaCookieKey := deps.MFACookieKey
	if len(mfaCookieKey) < 32 {
		mfaCookieKey = generateFallbackCookieKey()
	}
	authCSS, _ := fs.ReadFile(authweb.StaticFS(), "auth.css")
	authJS, _ := fs.ReadFile(authweb.StaticFS(), "auth.js")
	themeInitJS, _ := fs.ReadFile(authweb.StaticFS(), "theme-init.js")
	logoMark, _ := fs.ReadFile(authweb.StaticFS(), "logo-mark.png")
	userAvatars := deps.UserAvatars
	if userAvatars == nil {
		if ua, ok := deps.Identity.(inbound.UserAvatarUseCase); ok {
			userAvatars = ua
		}
	}
	return &Handler{
		authCSS:            authCSS,
		authJS:             authJS,
		themeInitJS:        themeInitJS,
		cssVersion:         assetVersion(authCSS),
		jsVersion:          assetVersion(authJS),
		themeInitJSVersion: assetVersion(themeInitJS),
		logoMark:           logoMark,
		authSvc:            deps.Auth,
		identitySvc:        deps.Identity,
		userAvatars:        userAvatars,
		realms:             deps.Realms,
		logos:              deps.Logos,
		flowStore:          deps.FlowStore,
		clients:            deps.Clients,
		recovery:           deps.Recovery,
		verify:             deps.Verification,
		emailChange:        deps.EmailChange,
		mfaSvc:             deps.MFA,
		rateLimiter:        deps.RateLimiter,
		mfaCookieKey:       mfaCookieKey,
		templates:          tmpls,
		staticHandler:      http.FileServer(http.FS(authweb.StaticFS())),
		cookieSecure:       deps.CookieSecure,
		trustedProxies:     deps.TrustedProxies,
	}, nil
}

// assetVersion returns a short digest of an embedded asset for its ?v= URL parameter.
func assetVersion(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:6])
}

// setAssetHeaders sets the headers of an embedded asset. A ?v= from another build (a page served
// by a newer instance during a rolling deploy) is not cached, so the old file does not stick
// under the new URL.
func setAssetHeaders(w http.ResponseWriter, r *http.Request, contentType, version string) {
	cacheControl := "public, max-age=3600"
	if v := r.URL.Query().Get("v"); v != "" && v != version {
		cacheControl = "no-store"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("X-Content-Type-Options", "nosniff")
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
	mux.HandleFunc("GET /realms/{slug}/account/avatar", h.handleAccountAvatarGet)
	mux.HandleFunc("POST /realms/{slug}/account/avatar", h.handleAccountAvatarUpload)
	mux.HandleFunc("POST /realms/{slug}/account/avatar/remove", h.handleAccountAvatarRemove)
	mux.HandleFunc("POST /realms/{slug}/account/email/change", h.handleAccountEmailChangeRequest)
	mux.HandleFunc("POST /realms/{slug}/account/email/resend", h.handleAccountEmailChangeResend)
	mux.HandleFunc("POST /realms/{slug}/account/email/verify", h.handleAccountEmailVerify)
	mux.HandleFunc("POST /realms/{slug}/account/email/cancel", h.handleAccountEmailChangeCancel)
	mux.HandleFunc("POST /realms/{slug}/account/delete", h.handleAccountDelete)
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
	mux.HandleFunc("GET /realms/{slug}/resend-verification", h.handleResendVerificationPage)
	mux.HandleFunc("POST /realms/{slug}/resend-verification", h.handleResendVerificationSubmit)
	mux.HandleFunc("GET /realms/{slug}/verify-email-change", h.handleVerifyEmailChangePage)
	mux.HandleFunc("POST /realms/{slug}/verify-email-change", h.handleVerifyEmailChangeSubmit)
	mux.HandleFunc("GET /realms/{slug}/approve-email-change", h.handleApproveEmailChangePage)
	mux.HandleFunc("POST /realms/{slug}/approve-email-change", h.handleApproveEmailChangeSubmit)
	mux.HandleFunc("GET /realms/{slug}/cancel-email-change", h.handleCancelEmailChangePage)
	mux.HandleFunc("POST /realms/{slug}/cancel-email-change", h.handleCancelEmailChangeSubmit)
	mux.HandleFunc("POST /realms/{slug}/account/logout", h.handleLogout)
	mux.HandleFunc("GET /realms/{slug}/logout/confirm", h.handleLogoutConfirmPage)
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
		sub == "/resend-verification" ||
		sub == "/verify-email-change" ||
		sub == "/approve-email-change" ||
		sub == "/cancel-email-change" ||
		sub == "/logout/confirm" ||
		sub == "/mfa" ||
		strings.HasPrefix(sub, "/mfa/") ||
		strings.HasPrefix(sub, "/account/") ||
		strings.HasPrefix(sub, "/static/")
}

func (h *Handler) recoveryAvailable(rl realmentity.Realm) bool {
	return h.recovery != nil && h.recovery.Available(rl)
}

func (h *Handler) canSendVerification(rl realmentity.Realm) bool {
	return h.verify != nil && h.verify.CanSend(rl)
}

func (h *Handler) handleRealmRoot(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if c, err := r.Cookie(sessioncookie.UserSessionCookieName); err == nil && c.Value != "" {
		if _, _, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value); err == nil {
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account", http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
}

func (h *Handler) handleStatic(w http.ResponseWriter, r *http.Request) {
	if !h.checkRawRateLimit(w, r, uuid.Nil(), outbound.PolicyPublicRead,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	file := r.PathValue("file")
	switch file {
	case "auth.css":
		if h.authCSS == nil {
			http.NotFound(w, r)
			return
		}
		setAssetHeaders(w, r, "text/css; charset=utf-8", h.cssVersion)
		_, _ = w.Write(h.authCSS)
	case "auth.js":
		if h.authJS == nil {
			http.NotFound(w, r)
			return
		}
		setAssetHeaders(w, r, "text/javascript; charset=utf-8", h.jsVersion)
		_, _ = w.Write(h.authJS)
	case "theme-init.js":
		if h.themeInitJS == nil {
			http.NotFound(w, r)
			return
		}
		setAssetHeaders(w, r, "text/javascript; charset=utf-8", h.themeInitJSVersion)
		_, _ = w.Write(h.themeInitJS)
	case "logo-mark.png":
		if len(h.logoMark) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(h.logoMark)
	case "theme.css":
		rl, ok := h.resolveActiveRealm(w, r)
		if !ok {
			return
		}
		css := buildThemeCSS(rl.Theme)
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if css != "" {
			_, _ = w.Write([]byte(css))
		}
	case "logo":
		h.serveRealmLogo(w, r)
	default:
		if token, ok := strings.CutPrefix(file, "avatars/"); ok && !strings.Contains(token, "/") {
			h.servePublicUserAvatar(w, r, token)
			return
		}
		http.NotFound(w, r)
	}
}

// servePublicUserAvatar serves a user's sanitized profile photo by opaque 256-bit token when
// the realm is active and opts into public_url on its avatar attribute. Every upload rotates
// the token, so responses are safely immutable and old URLs immediately return 404.
func (h *Handler) servePublicUserAvatar(w http.ResponseWriter, r *http.Request, token string) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if h.userAvatars == nil || !identityentity.ValidAvatarPublicToken(token) {
		http.NotFound(w, r)
		return
	}
	avatar, err := h.userAvatars.GetUserAvatarByPublicToken(r.Context(), rl.ID, token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	etag := `"` + avatar.SHA256 + `"`
	hdr := w.Header()
	hdr.Set("ETag", etag)
	hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hdr.Set("Content-Disposition", `inline; filename="avatar.png"`)
	hdr.Set("Cross-Origin-Resource-Policy", "cross-origin")
	if match := r.Header.Get("If-None-Match"); match != "" && (match == etag || match == "*") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", avatar.ContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(avatar.Data)))
	_, _ = w.Write(avatar.Data)
}

// serveRealmLogo serves the realm's sanitized logo. The image is public, like the sign-in page;
// it never reveals anything else about the realm. A ?v= matching the current digest marks the URL
// as immutable, since a new logo gets a new digest and pages link to it.
func (h *Handler) serveRealmLogo(w http.ResponseWriter, r *http.Request) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return
	}
	if rl.Logo == nil || h.logos == nil {
		http.NotFound(w, r)
		return
	}
	etag := `"` + rl.Logo.SHA256 + `"`
	h.setLogoHeaders(w, r, rl.Logo.SHA256, etag)
	if match := r.Header.Get("If-None-Match"); match != "" && (match == etag || match == "*") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	logo, err := h.logos.GetLogo(r.Context(), rl.ID)
	if err != nil {
		w.Header().Del("ETag")
		w.Header().Del("Cache-Control")
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", logo.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(logo.Data)))
	_, _ = w.Write(logo.Data)
}

func (h *Handler) setLogoHeaders(w http.ResponseWriter, r *http.Request, sha, etag string) {
	hdr := w.Header()
	hdr.Set("ETag", etag)
	if r.URL.Query().Get("v") == sha {
		hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		hdr.Set("Cache-Control", "public, max-age=300")
	}
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hdr.Set("Content-Disposition", `inline; filename="logo.png"`)
	hdr.Set("Cross-Origin-Resource-Policy", "cross-origin")
}

func (h *Handler) resolveActiveRealm(w http.ResponseWriter, r *http.Request) (realmentity.Realm, bool) {
	slug := r.PathValue("slug")
	rl, err := h.realms.GetBySlug(r.Context(), slug)
	if err != nil || rl.Status != realmentity.StatusActive {
		http.NotFound(w, r)
		return realmentity.Realm{}, false
	}
	return rl, true
}

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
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
	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)

	authReqID := queryAuthRequestID(r)
	data := h.loginPageData(r, rl, msg, csrfToken, authReqID)
	if r.URL.Query().Get("account_deleted") == "1" {
		data.Success = msg.AccountDeletedSuccess
	}
	h.render(w, r, http.StatusOK, "login.html", data)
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
	password := r.PostFormValue("password")
	authReqID := sanitizeAuthRequestID(r.FormValue("auth_request_id"))

	res, err := h.authSvc.AuthenticatePassword(r.Context(), rl, identifier, password, h.clientIP(r), r.UserAgent())
	if err != nil {
		if errors.Is(err, authentity.ErrMFARequired) && h.mfaSvc != nil && res.User.ID != uuid.Nil() {
			if !h.issueMFAChallengeCookie(w, r, rl, res.User.ID, mfaPurposeVerify, authReqID) {
				h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
				return
			}
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/mfa", http.StatusSeeOther)
			return
		}
		if errors.Is(err, authentity.ErrMFASetupRequired) && h.mfaSvc != nil && res.User.ID != uuid.Nil() {
			if !h.issueMFAChallengeCookie(w, r, rl, res.User.ID, mfaPurposeSetup, authReqID) {
				h.renderError(w, r, rl, msg, http.StatusInternalServerError, msg.FormUnavailable)
				return
			}
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/mfa/setup", http.StatusSeeOther)
			return
		}
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.loginPageData(r, rl, msg, csrfToken, authReqID)
		data.PrefillIdentifier = identifier
		if errors.Is(err, authentity.ErrEmailNotVerified) && res.User.ID != uuid.Nil() {
			// The password was proven: a short-lived signed cookie lets this browser ask for a new link.
			data.Error = msg.EmailNotVerified
			if h.canSendVerification(rl) && h.issueMFAChallengeCookie(w, r, rl, res.User.ID, mfaPurposeVerifyEmail, authReqID) {
				data.EmailUnverified = true
			}
			h.render(w, r, http.StatusForbidden, "login.html", data)
			return
		}

		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, authentity.ErrRateLimited):
			status = http.StatusTooManyRequests
			httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
			data.Error = msg.RateLimited
		case errors.Is(err, authentity.ErrRateLimitUnavailable):
			status = http.StatusServiceUnavailable
			data.Error = msg.FormUnavailable
		default:
			data.Error = msg.InvalidCredentials
		}
		h.render(w, r, status, "login.html", data)
		return
	}

	h.setRealmSessionCookies(w, rl, res.RawSessionToken, res.RawCSRFToken)

	h.redirectAfterAuthentication(w, r, rl, authReqID)
}

func (h *Handler) loginPageData(r *http.Request, rl realmentity.Realm, msg authweb.Messages, csrfToken, authReqID string) pageData {
	data := h.basePageData(rl, msg, msg.SignInTitle, false, csrfToken)
	data.IdentifierPrompt = h.identifierPrompt(r.Context(), rl, msg)
	data.AuthRequestID = authReqID
	data.SelfRegistrationEnabled = h.selfRegistrationAvailable(rl)
	data.PasswordResetAvailable = h.recoveryAvailable(rl)
	data.VerificationResendAvailable = h.canSendVerification(rl)
	return data
}

// redirectAfterAuthentication resumes the pending OIDC authorization request, so the user returns
// to the client application; without one the user lands on the account page.
func (h *Handler) redirectAfterAuthentication(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, authReqID string) {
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
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyPublicRead,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if !h.selfRegistrationAvailable(rl) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.RegistrationDisabled)
		return
	}

	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.RegistrationGeneric)
		return
	}

	csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)

	data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
	data.Fields = buildSchemaFields(sv.Definition, nil, true)
	data.AvatarField = buildRegisterAvatarField(sv.Definition, msg)
	data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
	data.AuthRequestID = queryAuthRequestID(r)
	h.render(w, r, http.StatusOK, "register.html", data)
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
	if !isSameOriginPost(r) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	isMultipart := isMultipartForm(r)
	if isMultipart {
		r.Body = http.MaxBytesReader(w, r.Body, identityentity.MaxAvatarUploadBytes+(512<<10))
		if err := r.ParseMultipartForm(identityentity.MaxAvatarUploadBytes); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				sv, _ := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
				csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
				data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
				data.Fields = buildSchemaFields(sv.Definition, nil, true)
				data.AvatarField = buildRegisterAvatarField(sv.Definition, msg)
				data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
				data.Error = msg.AvatarTooLargeError
				h.render(w, r, http.StatusRequestEntityTooLarge, "register.html", data)
				return
			}
			h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
	} else if err := r.ParseForm(); err != nil {
		h.renderError(w, r, rl, msg, http.StatusBadRequest, msg.InvalidForm)
		return
	}
	if !h.verifyFormCSRF(r, nil) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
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
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
		data.Fields = buildSchemaFields(sv.Definition, attrs, true)
		data.AvatarField = buildRegisterAvatarField(sv.Definition, msg)
		data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
		data.AuthRequestID = authReqID
		data.Error = formatAttributeValidationError(msg, err, msg.RegistrationGeneric)
		h.render(w, r, http.StatusBadRequest, "register.html", data)
		return
	}

	var rawAvatar []byte
	if isMultipart {
		var fileErr error
		rawAvatar, fileErr = readOptionalAvatarFile(r, "avatar")
		if fileErr != nil {
			csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
			data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
			data.Fields = buildSchemaFields(sv.Definition, attrs, true)
			data.AvatarField = buildRegisterAvatarField(sv.Definition, msg)
			data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
			data.AuthRequestID = authReqID
			data.Error = avatarErrorMessage(msg, fileErr)
			h.render(w, r, avatarErrorStatus(fileErr), "register.html", data)
			return
		}
	}

	var created identityentity.User
	if len(rawAvatar) > 0 {
		if regAvatar, ok := h.authSvc.(inbound.SelfRegistrationWithAvatar); ok {
			created, err = regAvatar.RegisterSelfWithAvatar(r.Context(), rl, attrs, rawAvatar, h.clientIP(r), authReqID)
		} else {
			err = identityentity.ErrAvatarNotEnabled
		}
	} else {
		created, err = h.authSvc.RegisterSelf(r.Context(), rl, attrs, h.clientIP(r), authReqID)
	}
	if err != nil && created.ID != uuid.Nil() {
		// The account exists but the e-mail could not be queued; "forgot password" or a later
		// sign-in attempt can still deliver a link, so the user gets the same confirmation page.
		slog.ErrorContext(r.Context(), "verification e-mail after self-registration failed", "realm", rl.Slug, "error", err)
		err = nil
	}
	if err != nil {
		csrfToken := h.ensureCSRFCookie(w, r, rl.Slug)
		data := h.basePageData(rl, msg, msg.RegisterTitle, false, csrfToken)
		data.Fields = buildSchemaFields(sv.Definition, attrs, true)
		data.AvatarField = buildRegisterAvatarField(sv.Definition, msg)
		data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
		data.AuthRequestID = authReqID

		status := http.StatusBadRequest
		switch {
		case errors.Is(err, authentity.ErrRateLimited):
			status = http.StatusTooManyRequests
			httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
			data.Error = msg.RateLimited
		case errors.Is(err, authentity.ErrRateLimitUnavailable):
			status = http.StatusServiceUnavailable
			data.Error = msg.FormUnavailable
		case isAvatarValidationError(err):
			status = avatarErrorStatus(err)
			data.Error = avatarErrorMessage(msg, err)
		case errors.Is(err, identityentity.ErrProfileTooLarge):
			data.Error = msg.AttrErrProfileTooLarge
		case errors.Is(err, identityentity.ErrInvalidUserAttributes):
			// Pre-database syntax/format validation does not reveal account existence.
			data.Error = formatAttributeValidationError(msg, err, msg.RegistrationGeneric)
		default:
			// Anti-enumeration: ErrDuplicateAttribute and unexpected errors return the neutral generic message.
			data.Error = msg.RegistrationGeneric
		}
		h.render(w, r, status, "register.html", data)
		return
	}

	data := h.basePageData(rl, msg, msg.VerifySentTitle, false, "")
	data.VerifySent = true
	data.AuthRequestID = authReqID
	h.render(w, r, http.StatusOK, "verify_email.html", data)
}

// selfRegistrationAvailable reports whether the realm accepts sign-ups: enabled by the realm and
// able to e-mail the verification link that sets the first password.
func (h *Handler) selfRegistrationAvailable(rl realmentity.Realm) bool {
	return rl.Settings.SelfRegistrationEnabled && h.canSendVerification(rl)
}

func (h *Handler) handleAccountPage(w http.ResponseWriter, r *http.Request) {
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
	if lang := authweb.NormalizeLocale(r.URL.Query().Get("lang")); lang != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     authweb.LangCookieName,
			Value:    lang,
			Path:     "/realms/" + rl.Slug,
			HttpOnly: true,
			Secure:   h.cookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   365 * 86400,
		})
	}
	tab := sanitizeAccountTab(r.URL.Query().Get("tab"))
	successMsg := accountNoticeMessage(r.URL.Query().Get("notice"), msg)
	h.renderAccountWithTab(w, r, rl, sess, user, tab, "", successMsg, nil)
}

func accountNoticeMessage(notice string, msg authweb.Messages) string {
	switch notice {
	case "email_requested":
		return msg.EmailChangeRequestedSuccess
	case "email_confirmed_new":
		return msg.EmailChangeAwaitingCurrent
	case "email_confirmed_current":
		return msg.EmailChangeAwaitingNew
	case "verification_sent":
		return msg.AccountVerifySent
	case "email_resent":
		return msg.EmailChangeResentSuccess
	case "email_cancelled":
		return msg.EmailChangeCancelledSuccess
	case "email_changed":
		return msg.EmailChangeConfirmedSuccess
	case "avatar_updated":
		return msg.AvatarUpdatedSuccess
	case "avatar_removed":
		return msg.AvatarRemovedSuccess
	default:
		return ""
	}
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
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", formatAttributeValidationError(msg, err, msg.ProfileValidationError), "", nil)
		return
	}
	// If the submitted recovery e-mail matches the current value, ignore it as a no-op; an attempt
	// to change it directly via /account/profile still hits step-up reauth and is then rejected by
	// identity.Service.UpdateUser with ErrEmailChangeRequiresVerification.
	if authentity.HasAccountEmail(rl) {
		if rawNew, ok := patch[rl.Settings.RecoveryEmailAttribute]; ok {
			curEmail, _ := user.Attributes[rl.Settings.RecoveryEmailAttribute].(string)
			if strings.EqualFold(strings.TrimSpace(fmt.Sprint(rawNew)), strings.TrimSpace(curEmail)) {
				delete(patch, rl.Settings.RecoveryEmailAttribute)
			}
		}
	}

	// Step-up: changing a login identifier from a (possibly stolen) session requires reauthentication,
	// so a session alone cannot permanently take over the account (V-2).
	if changesSensitiveIdentity(rl, sv.Definition, user, patch) {
		if _, err := h.authSvc.ReauthenticateForSensitiveChange(r.Context(), rl, user.ID,
			r.PostFormValue("current_password"), strings.TrimSpace(r.PostFormValue("code"))); err != nil {
			status := h.applyAccountErrorStatus(w, err)
			h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", accountMFAError(msg, err), "", nil, "reauth", status)
			return
		}
	}

	ver, _ := strconv.Atoi(r.FormValue("version"))
	if ver <= 0 {
		ver = user.Version
	}

	res, err := h.identitySvc.UpdateUser(r.Context(), rl, auditentity.ActorUser, &user.ID, user.ID, ver,
		inbound.UserUpdate{Attributes: patch, SelfEdit: true})
	if err != nil {
		h.renderAccountWithTab(w, r, rl, sess, user, "profile", profileUpdateError(msg, err), "", nil)
		return
	}
	h.renderAccountWithTab(w, r, rl, sess, res.User, "profile", "", msg.SuccessSaved, nil)
}

func (h *Handler) handleAccountAvatarGet(w http.ResponseWriter, r *http.Request) {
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
	if user.Avatar == nil || h.userAvatars == nil {
		http.NotFound(w, r)
		return
	}
	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if attr, has := sv.Definition.AvatarAttribute(); !has || !attr.VisibleToUser {
		http.NotFound(w, r)
		return
	}
	etag := `"` + user.Avatar.SHA256 + `"`
	hdr := w.Header()
	hdr.Set("ETag", etag)
	if r.URL.Query().Get("v") == user.Avatar.SHA256 {
		hdr.Set("Cache-Control", "private, max-age=31536000, immutable")
	} else {
		hdr.Set("Cache-Control", "private, no-cache")
	}
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hdr.Set("Content-Disposition", `inline; filename="avatar.png"`)
	hdr.Set("Cross-Origin-Resource-Policy", "same-origin")
	if match := r.Header.Get("If-None-Match"); match != "" && (match == etag || match == "*") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	avatar, err := h.userAvatars.GetUserAvatar(r.Context(), rl.ID, user.ID)
	if err != nil {
		hdr.Del("ETag")
		hdr.Del("Cache-Control")
		http.NotFound(w, r)
		return
	}
	hdr.Set("Content-Type", avatar.ContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(avatar.Data)))
	_, _ = w.Write(avatar.Data)
}

func (h *Handler) handleAccountAvatarUpload(w http.ResponseWriter, r *http.Request) {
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
	if !isSameOriginPost(r) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, identityentity.MaxAvatarUploadBytes+(512<<10))
	if err := r.ParseMultipartForm(identityentity.MaxAvatarUploadBytes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", msg.AvatarTooLargeError, "", nil, "", http.StatusRequestEntityTooLarge)
			return
		}
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", msg.InvalidForm, "", nil, "", http.StatusBadRequest)
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if h.userAvatars == nil {
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", msg.AvatarNotEnabledError, "", nil, "", http.StatusForbidden)
		return
	}
	raw, err := readOptionalAvatarFile(r, "avatar")
	if err != nil {
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", avatarErrorMessage(msg, err), "", nil, "", avatarErrorStatus(err))
		return
	}
	if len(raw) == 0 {
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", msg.AvatarMissingFileError, "", nil, "", http.StatusBadRequest)
		return
	}
	ver, _ := strconv.Atoi(r.FormValue("version"))
	if ver <= 0 {
		ver = user.Version
	}
	if _, err := h.userAvatars.SetUserAvatar(r.Context(), rl.ID, auditentity.ActorUser, &user.ID, user.ID, ver, raw, true); err != nil {
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", avatarErrorMessage(msg, err), "", nil, "", avatarErrorStatus(err))
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=avatar_updated", http.StatusSeeOther)
}

func (h *Handler) handleAccountAvatarRemove(w http.ResponseWriter, r *http.Request) {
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
	if h.userAvatars == nil {
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", msg.AvatarNotEnabledError, "", nil, "", http.StatusForbidden)
		return
	}
	ver, _ := strconv.Atoi(r.FormValue("version"))
	if ver <= 0 {
		ver = user.Version
	}
	if _, err := h.userAvatars.RemoveUserAvatar(r.Context(), rl.ID, auditentity.ActorUser, &user.ID, user.ID, ver, true); err != nil {
		if errors.Is(err, identityentity.ErrAvatarNotFound) {
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile", http.StatusSeeOther)
			return
		}
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", avatarErrorMessage(msg, err), "", nil, "", avatarErrorStatus(err))
		return
	}
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/account?tab=profile&notice=avatar_removed", http.StatusSeeOther)
}

func (h *Handler) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	rl, sess, user, ok := h.requireUserSession(w, r)
	if !ok {
		return
	}
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	if !h.verifyFormCSRF(r, sess.CSRFTokenHash) {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.InvalidCSRF)
		return
	}
	if !rl.Settings.SelfDeletionEnabled {
		h.renderError(w, r, rl, msg, http.StatusForbidden, msg.DeleteAccountDisabled)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderAccountWithTabState(w, r, rl, sess, user, "profile", msg.InvalidForm, "", nil, "delete")
		return
	}
	if r.FormValue("confirm_delete") != "true" {
		h.renderAccountWithTabState(w, r, rl, sess, user, "profile", msg.DeleteAccountConfirmError, "", nil, "delete")
		return
	}

	err := h.authSvc.DeleteOwnAccount(r.Context(), rl, sess, r.PostFormValue("current_password"), strings.TrimSpace(r.PostFormValue("code")))
	if err != nil {
		switch {
		case errors.Is(err, authentity.ErrSelfDeletionDisabled):
			h.renderError(w, r, rl, msg, http.StatusForbidden, msg.DeleteAccountDisabled)
			return
		case errors.Is(err, authentity.ErrSessionInvalid):
			h.clearRealmSessionCookies(w, rl.Slug)
			http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
			return
		default:
			status := h.applyAccountErrorStatus(w, err)
			h.renderAccountWithTabStatus(w, r, rl, sess, user, "profile", accountMFAError(msg, err), "", nil, "delete", status)
			return
		}
	}

	h.clearRealmSessionCookies(w, rl.Slug)
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login?account_deleted=1", http.StatusSeeOther)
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

	newPW := r.PostFormValue("new_password")
	if r.Form.Has("confirm_password") && newPW != r.PostFormValue("confirm_password") {
		h.renderAccountWithTab(w, r, rl, sess, user, "security", msg.PasswordMismatch, "", nil)
		return
	}

	err := h.authSvc.ChangePassword(r.Context(), rl, sess, r.PostFormValue("current_password"), newPW)
	if err != nil {
		errMsg := msg.CurrentPasswordIncorrect
		status := http.StatusOK
		switch {
		case errors.Is(err, authentity.ErrWeakPassword):
			errMsg = msg.WeakPassword
		case errors.Is(err, authentity.ErrRateLimited):
			errMsg = msg.RateLimited
			status = h.applyAccountErrorStatus(w, err)
		case errors.Is(err, authentity.ErrRateLimitUnavailable):
			errMsg = msg.FormUnavailable
			status = http.StatusServiceUnavailable
		}
		h.renderAccountWithTabStatus(w, r, rl, sess, user, "security", errMsg, "", nil, "", status)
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
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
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
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	if err := h.authSvc.RevokeAllSessions(r.Context(), rl, sess.UserID, auditentity.ActorUser, &sess.UserID); err != nil {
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
	if !h.checkPageRateLimit(w, r, rl, msg, outbound.PolicyAuthAccountOps,
		outbound.RateLimitSubject{Dimension: outbound.DimSession, Key: sess.ID.String()},
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: h.clientIP(r)},
	) {
		return
	}
	_ = h.authSvc.LogoutSession(r.Context(), rl, sess)
	h.clearRealmSessionCookies(w, rl.Slug)
	http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
}

func (h *Handler) requireUserSession(w http.ResponseWriter, r *http.Request) (realmentity.Realm, authentity.Session, identityentity.User, bool) {
	rl, ok := h.resolveActiveRealm(w, r)
	if !ok {
		return realmentity.Realm{}, authentity.Session{}, identityentity.User{}, false
	}
	c, err := r.Cookie(sessioncookie.UserSessionCookieName)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return realmentity.Realm{}, authentity.Session{}, identityentity.User{}, false
	}
	sess, user, err := h.authSvc.ValidateSession(r.Context(), rl, c.Value)
	if err != nil {
		h.clearRealmSessionCookies(w, rl.Slug)
		http.Redirect(w, r, "/realms/"+url.PathEscape(rl.Slug)+"/login", http.StatusSeeOther)
		return realmentity.Realm{}, authentity.Session{}, identityentity.User{}, false
	}
	return rl, sess, user, true
}

func sanitizeAccountTab(raw string) string {
	switch tab := strings.ToLower(strings.TrimSpace(raw)); tab {
	case "security", "mfa", "sessions":
		return tab
	default:
		return "profile"
	}
}

func accountTabTitle(tab string, msg authweb.Messages) string {
	switch tab {
	case "security":
		return msg.TabSecurity + " — " + msg.AccountTitle
	case "mfa":
		return msg.TabMFA + " — " + msg.AccountTitle
	case "sessions":
		return msg.TabSessions + " — " + msg.AccountTitle
	default:
		return msg.TabProfile + " — " + msg.AccountTitle
	}
}

func (h *Handler) renderAccountWithTab(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, sess authentity.Session, user identityentity.User, tab, errMsg, successMsg string, freshCodes []string) {
	h.renderAccountWithTabStatus(w, r, rl, sess, user, tab, errMsg, successMsg, freshCodes, "", http.StatusOK)
}

func (h *Handler) renderAccountWithTabState(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, sess authentity.Session, user identityentity.User, tab, errMsg, successMsg string, freshCodes []string, openMFAAction string) {
	h.renderAccountWithTabStatus(w, r, rl, sess, user, tab, errMsg, successMsg, freshCodes, openMFAAction, http.StatusOK)
}

func (h *Handler) applyAccountErrorStatus(w http.ResponseWriter, err error) int {
	switch {
	case errors.Is(err, authentity.ErrRateLimited):
		httpapi.SetRetryAfter(w, authentity.RetryAfterFrom(err))
		return http.StatusTooManyRequests
	case errors.Is(err, authentity.ErrRateLimitUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusOK
	}
}

func (h *Handler) checkPageRateLimit(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, msg authweb.Messages, policy outbound.RateLimitPolicy, subjects ...outbound.RateLimitSubject) bool {
	if h.rateLimiter == nil {
		return true
	}
	dec, err := h.rateLimiter.Allow(r.Context(), policy, rl.ID, subjects...)
	if err != nil {
		h.renderError(w, r, rl, msg, http.StatusServiceUnavailable, msg.FormUnavailable)
		return false
	}
	if !dec.Allowed {
		httpapi.SetRetryAfter(w, dec.RetryAfter)
		h.renderError(w, r, rl, msg, http.StatusTooManyRequests, msg.RateLimited)
		return false
	}
	return true
}

func (h *Handler) checkRawRateLimit(w http.ResponseWriter, r *http.Request, realmID uuid.UUID, policy outbound.RateLimitPolicy, subjects ...outbound.RateLimitSubject) bool {
	if h.rateLimiter == nil {
		return true
	}
	dec, err := h.rateLimiter.Allow(r.Context(), policy, realmID, subjects...)
	if err != nil {
		http.Error(w, "service temporarily unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !dec.Allowed {
		httpapi.SetRetryAfter(w, dec.RetryAfter)
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return false
	}
	return true
}

type accountRenderOpts struct {
	Tab                 string
	ErrMsg              string
	SuccessMsg          string
	FreshCodes          []string
	OpenMFAAction       string
	EmailChangeNewValue string
	Status              int
}

func (h *Handler) renderAccountWithTabStatus(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, sess authentity.Session, user identityentity.User, tab, errMsg, successMsg string, freshCodes []string, openMFAAction string, status int) {
	h.renderAccountPage(w, r, rl, sess, user, accountRenderOpts{
		Tab:           tab,
		ErrMsg:        errMsg,
		SuccessMsg:    successMsg,
		FreshCodes:    freshCodes,
		OpenMFAAction: openMFAAction,
		Status:        status,
	})
}

func (h *Handler) renderAccountPage(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, sess authentity.Session, user identityentity.User, opts accountRenderOpts) {
	msg := authweb.ResolveMessages(r, rl.Theme.DefaultLocale)
	sv, _ := h.identitySvc.GetPublishedSchema(r.Context(), rl.ID)
	sessions, _ := h.authSvc.ListUserSessions(r.Context(), rl.ID, user.ID)

	csrfCookie, _ := r.Cookie(sessioncookie.AuthCSRFCookieName)
	csrfToken := ""
	if csrfCookie != nil {
		csrfToken = csrfCookie.Value
	}

	activeTab := sanitizeAccountTab(opts.Tab)
	data := h.basePageData(rl, msg, accountTabTitle(activeTab, msg), true, csrfToken)
	data.IsAccountPortal = true
	data.ActiveTab = activeTab
	data.UserVersion = user.Version
	data.PasswordMinLength = rl.Settings.EffectivePasswordMinLength()
	data.SelfDeletionEnabled = rl.Settings.SelfDeletionEnabled
	data.EmailVerified = authentity.HasAccountEmail(rl) && user.EmailVerified()
	data.OpenMFAAction = opts.OpenMFAAction
	data.OpenDeleteAccount = opts.OpenMFAAction == "delete"
	data.OpenEmailChange = opts.OpenMFAAction == "email"
	data.EmailChangeNewValue = opts.EmailChangeNewValue

	timeFmt := "2006-01-02 15:04 UTC"
	dateFmt := "2006-01-02"
	if msg.Lang == "pt-BR" {
		timeFmt = "02/01/2006 15:04 UTC"
		dateFmt = "02/01/2006"
	}
	if !user.CreatedAt.IsZero() {
		data.MemberSince = user.CreatedAt.UTC().Format(dateFmt)
	}

	loginAttrSet := make(map[string]bool, len(sv.Definition.Attributes))
	for _, attr := range sv.Definition.Attributes {
		if attr.LoginIdentifier {
			loginAttrSet[attr.Name] = true
		}
	}

	dedicatedEmailAttr := ""
	if authentity.HasAccountEmail(rl) {
		dedicatedEmailAttr = rl.Settings.RecoveryEmailAttribute
	}
	data.EmailChangeAvailable = h.emailChange != nil && h.emailChange.CanChange(rl)

	if h.emailChange != nil && dedicatedEmailAttr != "" {
		if pending, err := h.emailChange.GetPending(r.Context(), rl.ID, user.ID); err == nil && pending != nil {
			data.PendingEmailChange = &pendingEmailChangeView{
				NewEmail:  pending.NewEmail,
				ExpiresAt: pending.ExpiresAt.UTC().Format(timeFmt),

				RequiresCurrent:  pending.RequiresCurrentConfirmation,
				NewConfirmed:     !pending.AwaitingNew(),
				CurrentConfirmed: pending.RequiresCurrentConfirmation && !pending.AwaitingCurrent(),
			}
		}
	}

	allFields := buildSchemaFields(sv.Definition, user.Attributes, false)
	for i := range allFields {
		if data.EmailVerified && rl.Settings.RecoveryEmailAttribute != "" && allFields[i].Name == rl.Settings.RecoveryEmailAttribute {
			allFields[i].EmailVerified = true
		}
		if allFields[i].InputType == "checkbox" {
			if allFields[i].BoolValue {
				allFields[i].DisplayValue = msg.BooleanYes
			} else {
				allFields[i].DisplayValue = msg.BooleanNo
			}
		} else {
			allFields[i].DisplayValue = allFields[i].Value
		}

		// When the realm's recovery e-mail is user-editable (or has a pending change), manage it in
		// the dedicated Account E-mail section rather than as a raw profile form input.
		if dedicatedEmailAttr != "" && allFields[i].Name == dedicatedEmailAttr &&
			(allFields[i].Editable || data.PendingEmailChange != nil || allFields[i].Value != "" && !data.EmailVerified) {
			data.AccountEmail = &accountEmailView{
				Label:         allFields[i].Label,
				Description:   allFields[i].Description,
				Value:         allFields[i].Value,
				Verified:      data.EmailVerified,
				Editable:      allFields[i].Editable,
				CanSelfChange: allFields[i].Editable && data.EmailChangeAvailable,
				CanVerify:     allFields[i].Value != "" && !data.EmailVerified && h.canSendVerification(rl),
				IsLogin:       loginAttrSet[allFields[i].Name],
			}
			continue
		}

		if allFields[i].Editable {
			if loginAttrSet[allFields[i].Name] {
				data.NeedsProfileReauth = true
			}
			data.EditableFields = append(data.EditableFields, allFields[i])
		} else {
			data.ReadOnlyFields = append(data.ReadOnlyFields, allFields[i])
		}
	}
	data.Fields = allFields
	data.DisplayName, data.PrimaryIdentifier, data.AvatarInitials = deriveAccountIdentity(sv.Definition, user)
	if avatarAttr, hasAvatar := sv.Definition.AvatarAttribute(); hasAvatar && avatarAttr.VisibleToUser && h.userAvatars != nil {
		label := avatarAttr.Label
		if label == "" {
			label = msg.AvatarSectionHeading
		}
		photoURL := ""
		if user.Avatar != nil {
			photoURL = "/realms/" + url.PathEscape(rl.Slug) + "/account/avatar?v=" + url.QueryEscape(user.Avatar.SHA256)
		}
		data.AvatarURL = photoURL
		data.AccountAvatar = &accountAvatarView{
			Label:       label,
			Description: avatarAttr.Description,
			HasPhoto:    photoURL != "",
			PhotoURL:    photoURL,
			Editable:    avatarAttr.EditableByUser,
		}
	}
	step := 1
	if data.AccountAvatar != nil {
		data.AvatarStepNum = step
		step++
	}
	if len(data.EditableFields) > 0 {
		data.EditableStepNum = step
		step++
	}
	if data.AccountEmail != nil {
		data.EmailStepNum = step
		step++
	}
	if len(data.ReadOnlyFields) > 0 {
		data.ReadOnlyStepNum = step
	}
	data.MFAPolicyRequired = rl.Settings.MFARequired()
	data.FreshRecoveryCodes = opts.FreshCodes
	data.Error = opts.ErrMsg
	data.Success = opts.SuccessMsg

	if h.mfaSvc != nil {
		data.MFAAvailable = true
		if st, err := h.mfaSvc.Status(r.Context(), rl.ID, user.ID); err == nil {
			data.MFAEnabled = st.Enabled
			if data.AccountEmail != nil {
				data.AccountEmail.NeedsCurrent = authentity.CurrentEmailConfirmationRequired(rl.Settings, st, data.EmailVerified, time.Now().UTC())
			}
			data.MFAPending = st.Pending
			data.MFARecoveryRemaining = st.RemainingRecoveryCodes
			data.MFARecoveryLow = st.Enabled && st.RemainingRecoveryCodes <= 2
			if st.Pending {
				if enroll, err := h.mfaSvc.PendingEnrollment(r.Context(), rl, user.ID, accountNameFrom(sv.Definition, user)); err == nil {
					data.MFAManualSecret = enroll.Secret
					data.MFAQRURL = "/realms/" + url.PathEscape(rl.Slug) + "/account/mfa/qr"
				}
			}
		}
	}

	data.CurrentSessionAMR = msg.SessionMethodPassword
	if slices.Contains(sess.AMR, "otp") {
		data.CurrentSessionAMR = msg.SessionMethodMFA
	}

	orderedSessions := slices.Clone(sessions)
	slices.SortStableFunc(orderedSessions, func(a, b authentity.Session) int {
		aCur := a.ID == sess.ID
		bCur := b.ID == sess.ID
		if aCur != bCur {
			if aCur {
				return -1
			}
			return 1
		}
		return b.AuthTime.Compare(a.AuthTime)
	})

	for _, s := range orderedSessions {
		amrLabel := msg.SessionMethodPassword
		if slices.Contains(s.AMR, "otp") {
			amrLabel = msg.SessionMethodMFA
		}
		isCurrent := s.ID == sess.ID
		if isCurrent {
			data.CurrentSessionAMR = amrLabel
		}
		data.Sessions = append(data.Sessions, sessionView{
			ID:            s.ID.String(),
			IDShort:       s.ID.String()[:8],
			AuthTime:      s.AuthTime.UTC().Format(timeFmt),
			ExpiresAt:     s.ExpiresAt.UTC().Format(timeFmt),
			IdleExpiresAt: s.IdleExpiresAt.UTC().Format(timeFmt),
			AMRLabel:      amrLabel,
			Current:       isCurrent,
		})
	}
	data.SessionCount = len(data.Sessions)
	status := opts.Status
	if status <= 0 {
		status = http.StatusOK
	}
	h.render(w, r, status, "account.html", data)
}

func (h *Handler) setRealmSessionCookies(w http.ResponseWriter, rl realmentity.Realm, rawSess, rawCSRF string) {
	path := "/realms/" + rl.Slug
	absTTL := int(rl.Settings.EffectiveSessionTTL().Seconds())
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.UserSessionCookieName,
		Value:    rawSess,
		Path:     path,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   absTTL,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.AuthCSRFCookieName,
		Value:    rawCSRF,
		Path:     path,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   absTTL,
	})
}

func (h *Handler) clearRealmSessionCookies(w http.ResponseWriter, slug string) {
	sessioncookie.ClearUserSessionCookies(w, slug, h.cookieSecure)
}

func (h *Handler) ensureCSRFCookie(w http.ResponseWriter, r *http.Request, slug string) string {
	if c, err := r.Cookie(sessioncookie.AuthCSRFCookieName); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	return h.issueFreshCSRFCookie(w, slug)
}

func (h *Handler) issueFreshCSRFCookie(w http.ResponseWriter, slug string) string {
	raw := generateCSRFToken()
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.AuthCSRFCookieName,
		Value:    raw,
		Path:     "/realms/" + slug,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
	return raw
}

func (h *Handler) verifyFormCSRF(r *http.Request, expectedHash []byte) bool {
	if secFetch := r.Header.Get("Sec-Fetch-Site"); secFetch != "" && secFetch != "same-origin" && secFetch != "none" {
		return false
	}
	formToken := r.PostFormValue("_csrf")
	if formToken == "" {
		return false
	}
	if len(expectedHash) > 0 {
		return subtle.ConstantTimeCompare(authentity.HashSessionToken(formToken), expectedHash) == 1
	}
	c, err := r.Cookie(sessioncookie.AuthCSRFCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(formToken), []byte(c.Value)) == 1
}

func (h *Handler) identifierPrompt(ctx context.Context, rl realmentity.Realm, msg authweb.Messages) string {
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
	Msg                         authweb.Messages
	PageTitle                   string
	RealmSlug                   string
	RealmName                   string
	RealmSubtitle               string
	HasCustomTheme              bool
	HasLogo                     bool
	LogoVersion                 string
	CSSVersion                  string
	JSVersion                   string
	ThemeInitJSVersion          string
	Wide                        bool
	IsAccountPortal             bool
	ActiveTab                   string
	DisplayName                 string
	PrimaryIdentifier           string
	AvatarInitials              string
	AvatarURL                   string
	AvatarField                 *avatarFieldView
	AccountAvatar               *accountAvatarView
	AvatarStepNum               int
	EditableStepNum             int
	EmailStepNum                int
	ReadOnlyStepNum             int
	EmailVerified               bool
	MemberSince                 string
	CurrentSessionAMR           string
	SessionCount                int
	CSRFToken                   string
	AuthRequestID               string
	PrefillIdentifier           string
	IdentifierPrompt            string
	SelfRegistrationEnabled     bool
	SelfDeletionEnabled         bool
	OpenDeleteAccount           bool
	PasswordResetAvailable      bool
	PasswordResetUnavailable    bool
	ResetToken                  string
	Info                        string
	PasswordMinLength           int
	UserVersion                 int
	Fields                      []fieldView
	EditableFields              []fieldView
	ReadOnlyFields              []fieldView
	NeedsProfileReauth          bool
	AccountEmail                *accountEmailView
	PendingEmailChange          *pendingEmailChangeView
	EmailChangeAvailable        bool
	OpenEmailChange             bool
	EmailChangeNewValue         string
	EmailChangePreview          *emailChangePreviewView
	VerificationResendAvailable bool
	Sessions                    []sessionView
	MFAAvailable                bool
	MFAEnabled                  bool
	MFAPending                  bool
	MFAPolicyRequired           bool
	MFAManualSecret             string
	MFAQRURL                    string
	FreshRecoveryCodes          []string
	MFARecoveryRemaining        int
	MFARecoveryLow              bool
	OpenMFAAction               string
	MFAContinueURL              string
	ConsentClientName           string
	ConsentScopes               []string
	Error                       string
	Success                     string
	EmailUnverified             bool
	VerifySent                  bool
	VerifyNeedsPassword         bool
	LogoutParams                []hiddenParam

	// realmID scopes the lookup of AuthRequestID when building the page's CSP (not rendered).
	realmID uuid.UUID
}

// hiddenParam is a name/value pair carried through a form as a hidden input.
type hiddenParam struct {
	Name  string
	Value string
}

type fieldView struct {
	Name          string
	Label         string
	Description   string
	InputType     string
	Step          string
	Required      bool
	Editable      bool
	IsIdentifier  bool
	EmailVerified bool
	Autocomplete  string
	Value         string
	DisplayValue  string
	BoolValue     bool
	Options       []string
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

type accountEmailView struct {
	Label         string
	Description   string
	Value         string
	Verified      bool
	Editable      bool
	CanSelfChange bool
	// CanVerify offers a new confirmation link for an address that is not verified.
	CanVerify bool
	// IsLogin tells that the address signs the user in, so a change asks for confirmation first.
	IsLogin bool
	// NeedsCurrent tells that the current address will have to confirm a change too.
	NeedsCurrent bool
}

type pendingEmailChangeView struct {
	NewEmail  string
	ExpiresAt string
	// RequiresCurrent tells that the current address must confirm too.
	RequiresCurrent  bool
	NewConfirmed     bool
	CurrentConfirmed bool
}

type emailChangePreviewView struct {
	OldEmail string
	NewEmail string
}

type avatarFieldView struct {
	Name        string
	Label       string
	Description string
}

type accountAvatarView struct {
	Label       string
	Description string
	HasPhoto    bool
	PhotoURL    string
	Editable    bool
}

func (h *Handler) basePageData(rl realmentity.Realm, msg authweb.Messages, title string, wide bool, csrfToken string) pageData {
	hasTheme := safeHexCSS(rl.Theme.PrimaryColor) != "" || safeHexCSS(rl.Theme.BackgroundColor) != ""
	var logoVersion string
	if rl.Logo != nil && h.logos != nil {
		logoVersion = rl.Logo.SHA256
	}
	return pageData{
		realmID:        rl.ID,
		Msg:            msg,
		PageTitle:      title,
		RealmSlug:      rl.Slug,
		RealmName:      rl.DisplayName,
		RealmSubtitle:  rl.Subtitle,
		HasCustomTheme: hasTheme,
		HasLogo:        logoVersion != "",
		LogoVersion:    logoVersion,
		Wide:           wide,
		CSRFToken:      csrfToken,
	}
}

// render renders a page. When the page belongs to an OIDC authorization (data.AuthRequestID), its
// forms can end in the redirect to the client (e.g. POST /login → /oidc/login →
// /authorize/callback → redirect_uri), so form-action also allows the origin of that request's
// redirect_uri. The provider validated it against the client's registration when the request was
// created; an unknown or expired request adds nothing.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, name string, data pageData) {
	h.renderWithFormAction(w, status, name, data, h.authRequestOrigin(r, data))
}

// authRequestOrigin returns the origin of the pending authorization request's redirect_uri, or "".
func (h *Handler) authRequestOrigin(r *http.Request, data pageData) string {
	if h.flowStore == nil || data.AuthRequestID == "" || data.realmID == uuid.Nil() {
		return ""
	}
	req, err := h.flowStore.GetPendingAuthRequest(r.Context(), data.realmID, data.AuthRequestID)
	if err != nil {
		return ""
	}
	return redirectOrigin(req.RedirectURI)
}

// renderWithFormAction renders a page whose form submission may end in a redirect to extraOrigin.
// Browsers apply CSP form-action to such redirects, so the origin must be allowed explicitly.
func (h *Handler) renderWithFormAction(w http.ResponseWriter, status int, name string, data pageData, extraOrigin string) {
	formAction := "'self'"
	if extraOrigin != "" {
		formAction += " " + extraOrigin
	}
	tmpl, ok := h.templates[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	data.CSSVersion, data.JSVersion, data.ThemeInitJSVersion = h.cssVersion, h.jsVersion, h.themeInitJSVersion
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	// img-src allows blob: so registration and account pages can show a local circular photo preview before upload.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; img-src 'self' blob:; style-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action "+formAction)
	w.WriteHeader(status)
	_ = tmpl.ExecuteTemplate(w, "layout.html", data)
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, rl realmentity.Realm, msg authweb.Messages, status int, errText string) {
	data := h.basePageData(rl, msg, msg.ErrorTitle, false, "")
	data.PasswordResetAvailable = h.recoveryAvailable(rl)
	data.Error = errText
	h.render(w, r, status, "error.html", data)
}

func (h *Handler) clientIP(r *http.Request) string {
	return clientip.From(r, h.trustedProxies)
}

func buildSchemaFields(def identityentity.SchemaDefinition, values map[string]any, forRegistration bool) []fieldView {
	fields := make([]fieldView, 0, len(def.Attributes))
	for _, attr := range def.Attributes {
		if !forRegistration && !attr.VisibleToUser {
			continue
		}
		if forRegistration && !attr.OnRegistration() {
			continue
		}
		if attr.Type == identityentity.TypeArray || attr.Type == identityentity.TypeAvatar {
			continue
		}
		fv := fieldView{
			Name:         attr.Name,
			Label:        attr.Label,
			Description:  attr.Description,
			Required:     attr.Required,
			Editable:     forRegistration || attr.EditableByUser,
			IsIdentifier: attr.LoginIdentifier || attr.Type == identityentity.TypeEmail || attr.Type == identityentity.TypePhone,
		}
		switch attr.Type {
		case identityentity.TypeEmail:
			fv.InputType = "email"
			fv.Autocomplete = "email"
		case identityentity.TypePhone:
			fv.InputType = "tel"
			fv.Autocomplete = "tel"
		case identityentity.TypeDate:
			fv.InputType = "date"
		case identityentity.TypeInteger:
			fv.InputType = "number"
			fv.Step = "1"
		case identityentity.TypeDecimal:
			fv.InputType = "number"
			fv.Step = "any"
		case identityentity.TypeBoolean:
			fv.InputType = "checkbox"
		case identityentity.TypeEnum:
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

// changesSensitiveIdentity reports whether the submitted patch alters a login identifier or the
// realm's recovery-e-mail attribute relative to the user's current values. Only then does a
// self-service profile edit require step-up reauthentication (V-2); ordinary edits stay seamless.
func changesSensitiveIdentity(rl realmentity.Realm, def identityentity.SchemaDefinition, user identityentity.User, patch map[string]any) bool {
	normalize := func(v any) string { return strings.ToLower(strings.TrimSpace(fmt.Sprint(v))) }
	for _, attr := range def.Attributes {
		if !attr.LoginIdentifier && attr.Name != rl.Settings.RecoveryEmailAttribute {
			continue
		}
		newVal, ok := patch[attr.Name]
		if !ok {
			continue
		}
		if normalize(newVal) != normalize(user.Attributes[attr.Name]) {
			return true
		}
	}
	return false
}

func parseSchemaFormAttributes(def identityentity.SchemaDefinition, r *http.Request, onlyEditable bool) (map[string]any, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	attrs := make(map[string]any)
	for _, attr := range def.Attributes {
		if onlyEditable && (!attr.EditableByUser || !attr.VisibleToUser) {
			continue
		}
		if !onlyEditable && !attr.OnRegistration() {
			continue
		}
		if attr.Type == identityentity.TypeArray || attr.Type == identityentity.TypeAvatar {
			continue
		}
		key := "attr_" + attr.Name
		if attr.Type == identityentity.TypeBoolean {
			attrs[attr.Name] = r.PostForm.Get(key) == "true"
			continue
		}
		if !r.PostForm.Has(key) {
			continue
		}
		raw := strings.TrimSpace(r.PostForm.Get(key))
		if raw == "" {
			if onlyEditable {
				if attr.Required {
					return nil, &identityentity.AttributeValidationError{
						AttributeName:  attr.Name,
						AttributeLabel: attr.Label,
						Code:           identityentity.ValidationRequired,
						Detail:         fmt.Sprintf("%s is required", attr.Name),
					}
				}
				attrs[attr.Name] = nil
			}
			continue
		}
		switch attr.Type {
		case identityentity.TypeInteger:
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return nil, &identityentity.AttributeValidationError{
					AttributeName:  attr.Name,
					AttributeLabel: attr.Label,
					Code:           identityentity.ValidationInvalidInteger,
					Detail:         fmt.Sprintf("invalid integer for %s", attr.Name),
				}
			}
			attrs[attr.Name] = v
		case identityentity.TypeDecimal:
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				return nil, &identityentity.AttributeValidationError{
					AttributeName:  attr.Name,
					AttributeLabel: attr.Label,
					Code:           identityentity.ValidationInvalidNumber,
					Detail:         fmt.Sprintf("invalid number for %s", attr.Name),
				}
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

func generateCSRFToken() string {
	buf := make([]byte, 32)
	rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func isSameOriginPost(r *http.Request) bool {
	if secFetch := r.Header.Get("Sec-Fetch-Site"); secFetch != "" && secFetch != "same-origin" && secFetch != "none" {
		return false
	}
	return true
}

func isMultipartForm(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && mt == "multipart/form-data"
}

func buildRegisterAvatarField(def identityentity.SchemaDefinition, msg authweb.Messages) *avatarFieldView {
	attr, ok := def.AvatarAttribute()
	if !ok || !attr.OnRegistration() {
		return nil
	}
	label := attr.Label
	if label == "" {
		label = msg.AvatarSectionHeading
	}
	return &avatarFieldView{
		Name:        attr.Name,
		Label:       label,
		Description: attr.Description,
	}
}

func readOptionalAvatarFile(r *http.Request, fieldName string) ([]byte, error) {
	if r.MultipartForm == nil {
		return nil, nil
	}
	f, hdr, err := r.FormFile(fieldName)
	if err != nil {
		if errors.Is(err, http.ErrMissingFile) {
			return nil, nil
		}
		return nil, identityentity.ErrInvalidAvatar
	}
	defer func() { _ = f.Close() }()
	// Browsers send an empty file part (filename == "", size == 0) when an optional file input is left blank.
	if hdr != nil && hdr.Filename == "" && hdr.Size == 0 {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, identityentity.MaxAvatarUploadBytes+1))
	if err != nil {
		return nil, identityentity.ErrInvalidAvatar
	}
	if len(raw) == 0 {
		return nil, identityentity.ErrInvalidAvatar
	}
	if len(raw) > identityentity.MaxAvatarUploadBytes {
		return nil, identityentity.ErrAvatarTooLarge
	}
	return raw, nil
}

func isAvatarValidationError(err error) bool {
	return errors.Is(err, identityentity.ErrAvatarTooLarge) ||
		errors.Is(err, identityentity.ErrUnsupportedAvatarFormat) ||
		errors.Is(err, identityentity.ErrInvalidAvatar) ||
		errors.Is(err, identityentity.ErrAvatarNotEnabled) ||
		errors.Is(err, identityentity.ErrAvatarNotEditable)
}

func avatarErrorStatus(err error) int {
	switch {
	case errors.Is(err, identityentity.ErrAvatarTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, identityentity.ErrUnsupportedAvatarFormat):
		return http.StatusUnsupportedMediaType
	case errors.Is(err, identityentity.ErrAvatarNotEditable), errors.Is(err, identityentity.ErrAvatarNotEnabled):
		return http.StatusForbidden
	case errors.Is(err, identityentity.ErrUserConflict):
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

func avatarErrorMessage(msg authweb.Messages, err error) string {
	switch {
	case errors.Is(err, identityentity.ErrAvatarTooLarge):
		return msg.AvatarTooLargeError
	case errors.Is(err, identityentity.ErrUnsupportedAvatarFormat):
		return msg.AvatarUnsupportedFormatError
	case errors.Is(err, identityentity.ErrAvatarNotEditable):
		return msg.AvatarNotEditableError
	case errors.Is(err, identityentity.ErrAvatarNotEnabled):
		return msg.AvatarNotEnabledError
	case errors.Is(err, identityentity.ErrUserConflict):
		return msg.ProfileConflictError
	default:
		return msg.AvatarInvalidError
	}
}
