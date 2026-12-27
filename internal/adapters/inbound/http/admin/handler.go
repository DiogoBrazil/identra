// Package adminhttp exposes the versioned administrative REST API under /api/v1/admin.
package adminhttp

import (
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// dependencyProblem extends the problem document of a blocked realm deletion with its links.
type dependencyProblem struct {
	httpapi.ProblemDetail
	UsersCount   *int `json:"users_count,omitempty"`
	ClientsCount *int `json:"clients_count,omitempty"`
}

// Deps groups the inbound use cases and configuration required by the Admin REST API handler.
type Deps struct {
	Admin        inbound.AdminUseCase
	Realm        inbound.RealmUseCase
	Identity     inbound.IdentityUseCase
	UserAvatars  inbound.UserAvatarUseCase
	Client       inbound.ClientUseCase
	Audit        inbound.AuditUseCase
	Key          inbound.KeyUseCase
	Auth         inbound.AuthUseCase
	Verification inbound.VerificationUseCase
	RateLimiter  outbound.RateLimiter
	ServerInfo   inbound.ServerInfo
	Logger       *slog.Logger
	CookieSecure bool
	// TrustedProxies lists the reverse proxies whose forwarding headers are believed.
	TrustedProxies []netip.Prefix
}

// Handler exposes the versioned administrative REST API under /api/v1/admin.
type Handler struct {
	adminSvc       inbound.AdminUseCase
	realmSvc       inbound.RealmUseCase
	identitySvc    inbound.IdentityUseCase
	userAvatarSvc  inbound.UserAvatarUseCase
	clientSvc      inbound.ClientUseCase
	auditSvc       inbound.AuditUseCase
	keySvc         inbound.KeyUseCase
	trustedProxies []netip.Prefix
	authSvc        inbound.AuthUseCase
	verifySvc      inbound.VerificationUseCase
	rateLimiter    outbound.RateLimiter
	serverInfo     inbound.ServerInfo
	cookieSecure   bool
	logger         *slog.Logger
}

// NewHandler constructs the admin API HTTP handler with explicit dependencies.
func NewHandler(deps Deps) *Handler {
	userAvatars := deps.UserAvatars
	if userAvatars == nil {
		if ua, ok := deps.Identity.(inbound.UserAvatarUseCase); ok {
			userAvatars = ua
		}
	}
	return &Handler{
		adminSvc:       deps.Admin,
		realmSvc:       deps.Realm,
		identitySvc:    deps.Identity,
		userAvatarSvc:  userAvatars,
		clientSvc:      deps.Client,
		auditSvc:       deps.Audit,
		keySvc:         deps.Key,
		authSvc:        deps.Auth,
		verifySvc:      deps.Verification,
		rateLimiter:    deps.RateLimiter,
		serverInfo:     deps.ServerInfo,
		cookieSecure:   deps.CookieSecure,
		logger:         deps.Logger,
		trustedProxies: deps.TrustedProxies,
	}
}

// RegisterRoutes mounts all /api/v1/admin endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/admin/auth/login", h.handleLogin)
	mux.Handle("POST /api/v1/admin/auth/logout", h.requireAuth(true, h.handleLogout))
	mux.Handle("GET /api/v1/admin/auth/me", h.requireAuth(false, h.handleMe))
	mux.Handle("GET /api/v1/admin/auth/mfa", h.requireAuth(false, h.handleMFAStatus))
	mux.Handle("GET /api/v1/admin/auth/mfa/qr", h.requireAuth(false, h.handleMFAQR))
	mux.Handle("POST /api/v1/admin/auth/mfa/enroll", h.requireAuth(true, h.handleMFAEnroll))
	mux.Handle("POST /api/v1/admin/auth/mfa/confirm", h.requireAuth(true, h.handleMFAConfirm))
	mux.Handle("POST /api/v1/admin/auth/mfa/disable", h.requireAuth(true, h.handleMFADisable))

	mux.Handle("POST /api/v1/admin/realms", h.requireAuth(true, h.handleCreateRealm))
	mux.Handle("GET /api/v1/admin/realms", h.requireAuth(false, h.handleListRealms))
	mux.Handle("GET /api/v1/admin/realms/{id}", h.requireAuth(false, h.handleGetRealm))
	mux.Handle("PATCH /api/v1/admin/realms/{id}", h.requireAuth(true, h.handleUpdateRealm))
	mux.Handle("GET /api/v1/admin/realms/{id}/logo", h.requireAuth(false, h.handleGetRealmLogo))
	mux.Handle("PUT /api/v1/admin/realms/{id}/logo", h.requireAuth(true, h.handlePutRealmLogo))
	mux.Handle("DELETE /api/v1/admin/realms/{id}/logo", h.requireAuth(true, h.handleDeleteRealmLogo))
	mux.Handle("POST /api/v1/admin/realms/{id}/disable", h.requireAuth(true, h.handleDisableRealm))
	mux.Handle("DELETE /api/v1/admin/realms/{id}", h.requireAuth(true, h.handleDeleteRealm))

	h.registerIdentityRoutes(mux)
	h.registerClientRoutes(mux)
	h.registerKeyRoutes(mux)
	h.registerAuditRoutes(mux)
	h.registerSessionRoutes(mux)
}

func (h *Handler) requireAuth(requireCSRF bool, next func(http.ResponseWriter, *http.Request, adminentity.SessionActor)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessioncookie.AdminSessionCookieName)
		if err != nil || cookie.Value == "" {
			if !h.allowAdminUnauth(w, r) {
				return
			}
			httpapi.WriteProblem(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required")
			return
		}
		actor, err := h.adminSvc.ValidateSession(r.Context(), cookie.Value)
		if err != nil {
			if !h.allowAdminUnauth(w, r) {
				return
			}
			httpapi.WriteProblem(w, r, http.StatusUnauthorized, "unauthorized", "Invalid or expired session")
			return
		}

		if h.rateLimiter != nil {
			policy := outbound.PolicyAdminAPIWrite
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				policy = outbound.PolicyAdminAPIRead
			}
			dec, rlErr := h.rateLimiter.Allow(r.Context(), policy, uuid.Nil(),
				outbound.RateLimitSubject{Dimension: outbound.DimAdmin, Key: actor.AdminID.String()},
			)
			if rlErr != nil {
				httpapi.WriteRateLimitUnavailable(w, r)
				return
			}
			if !dec.Allowed {
				httpapi.WriteRateLimited(w, r, dec.RetryAfter, "Too many administrative requests; retry later")
				return
			}
		}

		if requireCSRF {
			if secFetch := r.Header.Get("Sec-Fetch-Site"); secFetch != "" && secFetch != "same-origin" && secFetch != "none" {
				httpapi.WriteProblem(w, r, http.StatusForbidden, "csrf_rejected", "Cross-site state-changing request rejected")
				return
			}
			if !h.adminSvc.VerifyCSRF(actor, r.Header.Get("X-CSRF-Token")) {
				httpapi.WriteProblem(w, r, http.StatusForbidden, "csrf_invalid", "Missing or invalid CSRF token")
				return
			}
		}

		next(w, r, actor)
	})
}

func (h *Handler) allowAdminUnauth(w http.ResponseWriter, r *http.Request) bool {
	if h.rateLimiter == nil {
		return true
	}
	ip := clientip.From(r, h.trustedProxies)
	if ip == "" {
		return true
	}
	dec, err := h.rateLimiter.Allow(r.Context(), outbound.PolicyAdminUnauth, uuid.Nil(),
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: ip},
	)
	if err != nil {
		httpapi.WriteRateLimitUnavailable(w, r)
		return false
	}
	if !dec.Allowed {
		httpapi.WriteRateLimited(w, r, dec.RetryAfter, "Too many unauthorized requests; retry later")
		return false
	}
	return true
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

// loginRequestIsSameSite refuses a sign-in a foreign page could send through the browser (login
// CSRF): it must carry application/json, which a cross-origin page can only send after a CORS
// preflight this API never grants, and must not be marked cross-site by the browser.
func loginRequestIsSameSite(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/json"
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !loginRequestIsSameSite(r) {
		httpapi.WriteProblem(w, r, http.StatusUnsupportedMediaType, "invalid_request", "Sign-in requires a same-site application/json request")
		return
	}
	var req loginRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		// Return a generic message: echoing the Go decoder error leaks parser internals (R-4).
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Request body must be a valid JSON object")
		return
	}

	res, err := h.adminSvc.Authenticate(r.Context(), req.Email, req.Password, req.TOTPCode, clientip.From(r, h.trustedProxies))
	if err != nil {
		switch {
		case errors.Is(err, adminentity.ErrRateLimited):
			httpapi.WriteRateLimited(w, r, adminentity.RetryAfterFrom(err), "Too many sign-in attempts; try again later")
		case errors.Is(err, adminentity.ErrRateLimitUnavailable):
			httpapi.WriteRateLimitUnavailable(w, r)
		case errors.Is(err, adminentity.ErrMFARequired):
			httpapi.WriteProblem(w, r, http.StatusUnauthorized, "mfa_required", "TOTP verification code required")
		case errors.Is(err, adminentity.ErrInvalidMFACode), errors.Is(err, adminentity.ErrMFACodeReused), errors.Is(err, adminentity.ErrInvalidCredentials):
			httpapi.WriteProblem(w, r, http.StatusUnauthorized, "invalid_credentials", "Invalid email, password, or MFA code")
		default:
			httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Authentication failed")
		}
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.AdminSessionCookieName,
		Value:    res.RawSessionToken,
		Path:     "/api/v1/admin",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(adminentity.SessionTTL.Seconds()),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.AdminCSRFCookieName,
		Value:    res.RawCSRFToken,
		Path:     "/admin",
		HttpOnly: false,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(adminentity.SessionTTL.Seconds()),
	})

	httpapi.WriteJSON(w, http.StatusOK, map[string]any{
		"actor":      res.Actor,
		"csrf_token": res.RawCSRFToken,
	})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	_ = h.adminSvc.Logout(r.Context(), actor)
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.AdminSessionCookieName,
		Value:    "",
		Path:     "/api/v1/admin",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     sessioncookie.AdminCSRFCookieName,
		Value:    "",
		Path:     "/admin",
		HttpOnly: false,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleMe(w http.ResponseWriter, _ *http.Request, actor adminentity.SessionActor) {
	httpapi.WriteJSON(w, http.StatusOK, actor)
}

type createRealmRequest struct {
	Slug        string               `json:"slug"`
	DisplayName string               `json:"display_name"`
	Subtitle    string               `json:"subtitle"`
	Settings    realmentity.Settings `json:"settings"`
	Theme       realmentity.Theme    `json:"theme"`
}

func (h *Handler) handleCreateRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", "", "create_realm")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}

	var req createRealmRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Request body must be a valid JSON object")
		return
	}

	created, err := h.realmSvc.Create(r.Context(), &actor.AdminID, inbound.CreateRealmParams{
		Slug:        req.Slug,
		DisplayName: req.DisplayName,
		Subtitle:    req.Subtitle,
		Settings:    req.Settings,
		Theme:       req.Theme,
	})
	if err != nil {
		switch {
		case errors.Is(err, realmentity.ErrRealmConflict):
			httpapi.WriteProblem(w, r, http.StatusConflict, "realm_conflict", "Realm slug already exists")
		default:
			httpapi.WriteProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}

	w.Header().Set("ETag", httpapi.VersionETag(created.Version))
	httpapi.WriteJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleListRealms(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	limit := httpapi.IntQuery(r, "limit", 25)
	offset := httpapi.IntQuery(r, "offset", 0)

	var allowed []uuid.UUID
	if !actor.IsGlobalAdmin {
		allowed = actor.RealmIDs
		if allowed == nil {
			allowed = []uuid.UUID{}
		}
	}
	items, err := h.realmSvc.List(r.Context(), actor.IsGlobalAdmin, allowed, limit, offset)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Unable to list realms")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleGetRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizedRealmID(w, r, actor, "get_realm")
	if !ok {
		return
	}

	item, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		if errors.Is(err, realmentity.ErrRealmNotFound) {
			httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
			return
		}
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(item.Version))
	httpapi.WriteJSON(w, http.StatusOK, item)
}

type updateRealmRequest struct {
	Version     *int                  `json:"version"`
	DisplayName *string               `json:"display_name"`
	Subtitle    *string               `json:"subtitle"`
	Status      *realmentity.Status   `json:"status"`
	Settings    *realmentity.Settings `json:"settings"`
	Theme       *realmentity.Theme    `json:"theme"`
}

func (h *Handler) handleUpdateRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizedRealmID(w, r, actor, "update_realm")
	if !ok {
		return
	}

	var req updateRealmRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Request body must be a valid JSON object")
		return
	}
	// Disabling or re-enabling a realm is reserved to global administrators, as on /disable.
	if req.Status != nil {
		if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
			h.recordDenied(r, actor, "realm", realmID.String(), "update_realm_status")
			httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required to change the realm status")
			return
		}
	}

	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required for optimistic concurrency")
		return
	}

	updated, err := h.realmSvc.Update(r.Context(), auditentity.ActorAdministrator, &actor.AdminID, outbound.RealmUpdateParams{
		ID:              realmID,
		ExpectedVersion: expectedVersion,
		DisplayName:     req.DisplayName,
		Subtitle:        req.Subtitle,
		Status:          req.Status,
		Settings:        req.Settings,
		Theme:           req.Theme,
	})
	if err != nil {
		httpapi.WriteRealmUpdateError(w, r, err)
		return
	}

	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
}

// handleGetRealmLogo serves the realm logo to the console's preview.
func (h *Handler) handleGetRealmLogo(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizedRealmID(w, r, actor, "get_realm_logo")
	if !ok {
		return
	}
	logo, err := h.realmSvc.GetLogo(r.Context(), realmID)
	if err != nil {
		httpapi.WriteRealmUpdateError(w, r, err)
		return
	}
	etag := `"` + logo.SHA256 + `"`
	hdr := w.Header()
	hdr.Set("ETag", etag)
	hdr.Set("Cache-Control", "private, no-cache")
	hdr.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hdr.Set("Content-Disposition", `inline; filename="logo.png"`)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", logo.ContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(logo.Data)))
	_, _ = w.Write(logo.Data)
}

// handlePutRealmLogo uploads or replaces the realm logo. The body is the raw image; its format is
// detected from the content, never from Content-Type. If-Match carries the realm version.
func (h *Handler) handlePutRealmLogo(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizedRealmID(w, r, actor, "update_realm_logo")
	if !ok {
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required for optimistic concurrency")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, realmentity.MaxLogoUploadBytes+1))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) || len(raw) > realmentity.MaxLogoUploadBytes {
		httpapi.WriteRealmUpdateError(w, r, realmentity.ErrLogoTooLarge)
		return
	}
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Unable to read the uploaded image")
		return
	}
	updated, err := h.realmSvc.SetLogo(r.Context(), auditentity.ActorAdministrator, &actor.AdminID, realmID, expectedVersion, raw)
	if err != nil {
		httpapi.WriteRealmUpdateError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
}

// handleDeleteRealmLogo removes the realm logo; sign-in pages go back to the default mark.
func (h *Handler) handleDeleteRealmLogo(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizedRealmID(w, r, actor, "delete_realm_logo")
	if !ok {
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required for optimistic concurrency")
		return
	}
	updated, err := h.realmSvc.RemoveLogo(r.Context(), auditentity.ActorAdministrator, &actor.AdminID, realmID, expectedVersion)
	if err != nil {
		httpapi.WriteRealmUpdateError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDisableRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", r.PathValue("id"), "disable_realm")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}

	disabled, err := h.realmSvc.Disable(r.Context(), &actor.AdminID, realmID, expectedVersion)
	if err != nil {
		switch {
		case errors.Is(err, realmentity.ErrRealmNotFound):
			httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realmentity.ErrRealmConflict):
			httpapi.WriteProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		default:
			httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to disable realm")
		}
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, disabled)
}

func (h *Handler) handleDeleteRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", r.PathValue("id"), "delete_realm")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}

	if err := h.realmSvc.Delete(r.Context(), &actor.AdminID, realmID, expectedVersion); err != nil {
		var depErr *realmentity.DependencyError
		switch {
		case errors.Is(err, realmentity.ErrRealmNotFound):
			httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realmentity.ErrRealmConflict):
			httpapi.WriteProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		case errors.Is(err, realmentity.ErrRealmMustBeDisabled):
			httpapi.WriteProblem(w, r, http.StatusConflict, "realm_not_disabled", "Realm must be disabled before permanent deletion")
		case errors.As(err, &depErr):
			httpapi.WriteProblemDocument(w, http.StatusConflict, dependencyProblem{
				ProblemDetail: httpapi.NewProblem(r, http.StatusConflict, "realm_has_dependencies", depErr.Error()),
				UsersCount:    &depErr.UsersCount,
				ClientsCount:  &depErr.ClientsCount,
			})
		default:
			httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to delete realm")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) recordDenied(r *http.Request, actor adminentity.SessionActor, resourceType, resourceID, action string) {
	if h.auditSvc == nil {
		return
	}
	logger := h.logger
	if logger == nil {
		logger = slog.Default()
	}
	var realmID *uuid.UUID
	if id, err := uuid.Parse(r.PathValue("id")); err == nil {
		realmID = &id
	}
	if err := h.auditSvc.Record(r.Context(), auditentity.Event{
		RealmID:      realmID,
		EventType:    "admin.access.denied",
		ActorType:    auditentity.ActorAdministrator,
		ActorID:      &actor.AdminID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Outcome:      auditentity.OutcomeDenied,
		Metadata:     map[string]any{"action": action},
	}); err != nil {
		logger.ErrorContext(r.Context(), "failed to record denied administrative access",
			"action", action, "resource_type", resourceType, "resource_id", resourceID,
			"realm_id", realmID, "administrator_id", actor.AdminID, "error", err)
	}
}

// authorizedRealmID parses the {id} path value and checks the actor may act on that realm.
// On failure it writes the problem response, records denials, and returns false.
func (h *Handler) authorizedRealmID(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor, action string) (uuid.UUID, bool) {
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return uuid.Nil(), false
	}
	if err := h.adminSvc.AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), action)
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return uuid.Nil(), false
	}
	return realmID, true
}
