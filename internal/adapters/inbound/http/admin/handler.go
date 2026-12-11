// Package adminhttp exposes the versioned administrative REST API under /api/v1/admin.
package adminhttp

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/clientip"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// ProblemDetail implements RFC 9457 Problem Details for HTTP APIs.
type ProblemDetail struct {
	Type         string `json:"type"`
	Title        string `json:"title"`
	Status       int    `json:"status"`
	Detail       string `json:"detail,omitempty"`
	Instance     string `json:"instance,omitempty"`
	UsersCount   *int   `json:"users_count,omitempty"`
	ClientsCount *int   `json:"clients_count,omitempty"`
}

// Deps groups the inbound use cases and configuration required by the Admin REST API handler.
type Deps struct {
	Admin        inbound.AdminUseCase
	Realm        inbound.RealmUseCase
	Identity     inbound.IdentityUseCase
	Client       inbound.ClientUseCase
	Audit        inbound.AuditUseCase
	Key          inbound.KeyUseCase
	Auth         inbound.AuthUseCase
	Verification inbound.VerificationUseCase
	ServerInfo   inbound.ServerInfo
	CookieSecure bool
	// TrustedProxies lists the reverse proxies whose forwarding headers are believed.
	TrustedProxies []netip.Prefix
}

// Handler exposes the versioned administrative REST API under /api/v1/admin.
type Handler struct {
	adminSvc       inbound.AdminUseCase
	realmSvc       inbound.RealmUseCase
	identitySvc    inbound.IdentityUseCase
	clientSvc      inbound.ClientUseCase
	auditSvc       inbound.AuditUseCase
	keySvc         inbound.KeyUseCase
	trustedProxies []netip.Prefix
	authSvc        inbound.AuthUseCase
	verifySvc      inbound.VerificationUseCase
	serverInfo     inbound.ServerInfo
	cookieSecure   bool
}

// NewHandler constructs the admin API HTTP handler with explicit dependencies.
func NewHandler(deps Deps) *Handler {
	return &Handler{
		adminSvc:       deps.Admin,
		realmSvc:       deps.Realm,
		identitySvc:    deps.Identity,
		clientSvc:      deps.Client,
		auditSvc:       deps.Audit,
		keySvc:         deps.Key,
		authSvc:        deps.Auth,
		verifySvc:      deps.Verification,
		serverInfo:     deps.ServerInfo,
		cookieSecure:   deps.CookieSecure,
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
			writeProblem(w, r, http.StatusUnauthorized, "unauthorized", "Authentication required")
			return
		}
		actor, err := h.adminSvc.ValidateSession(r.Context(), cookie.Value)
		if err != nil {
			writeProblem(w, r, http.StatusUnauthorized, "unauthorized", "Invalid or expired session")
			return
		}

		if requireCSRF {
			if secFetch := r.Header.Get("Sec-Fetch-Site"); secFetch != "" && secFetch != "same-origin" && secFetch != "none" {
				writeProblem(w, r, http.StatusForbidden, "csrf_rejected", "Cross-site state-changing request rejected")
				return
			}
			if !h.adminSvc.VerifyCSRF(actor, r.Header.Get("X-CSRF-Token")) {
				writeProblem(w, r, http.StatusForbidden, "csrf_invalid", "Missing or invalid CSRF token")
				return
			}
		}

		next(w, r, actor)
	})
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
		writeProblem(w, r, http.StatusUnsupportedMediaType, "invalid_request", "Sign-in requires a same-site application/json request")
		return
	}
	var req loginRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	res, err := h.adminSvc.Authenticate(r.Context(), req.Email, req.Password, req.TOTPCode, clientip.From(r, h.trustedProxies))
	if err != nil {
		switch {
		case errors.Is(err, adminentity.ErrRateLimited):
			w.Header().Set("Retry-After", "300")
			writeProblem(w, r, http.StatusTooManyRequests, "rate_limited", "Too many sign-in attempts; try again later")
		case errors.Is(err, adminentity.ErrMFARequired):
			writeProblem(w, r, http.StatusUnauthorized, "mfa_required", "TOTP verification code required")
		case errors.Is(err, adminentity.ErrInvalidMFACode), errors.Is(err, adminentity.ErrMFACodeReused), errors.Is(err, adminentity.ErrInvalidCredentials):
			writeProblem(w, r, http.StatusUnauthorized, "invalid_credentials", "Invalid email, password, or MFA code")
		default:
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Authentication failed")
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

	writeJSON(w, http.StatusOK, map[string]any{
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
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleMe(w http.ResponseWriter, _ *http.Request, actor adminentity.SessionActor) {
	writeJSON(w, http.StatusOK, actor)
}

type createRealmRequest struct {
	Slug        string               `json:"slug"`
	DisplayName string               `json:"display_name"`
	Settings    realmentity.Settings `json:"settings"`
	Theme       realmentity.Theme    `json:"theme"`
}

func (h *Handler) handleCreateRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", "", "create_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}

	var req createRealmRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	created, err := h.realmSvc.Create(r.Context(), &actor.AdminID, inbound.CreateRealmParams{
		Slug:        req.Slug,
		DisplayName: req.DisplayName,
		Settings:    req.Settings,
		Theme:       req.Theme,
	})
	if err != nil {
		switch {
		case errors.Is(err, realmentity.ErrRealmConflict):
			writeProblem(w, r, http.StatusConflict, "realm_conflict", "Realm slug already exists")
		case errors.Is(err, realmentity.ErrInvalidSlug), errors.Is(err, realmentity.ErrSlugReserved),
			errors.Is(err, realmentity.ErrInvalidSettings), errors.Is(err, realmentity.ErrInvalidTheme),
			errors.Is(err, realmentity.ErrInvalidLogo):
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		default:
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}

	w.Header().Set("ETag", formatVersionETag(created.Version))
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleListRealms(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	limit := parseIntQuery(r, "limit", 25)
	offset := parseIntQuery(r, "offset", 0)

	var allowed []uuid.UUID
	if !actor.IsGlobalAdmin {
		allowed = actor.RealmIDs
		if allowed == nil {
			allowed = []uuid.UUID{}
		}
	}
	items, err := h.realmSvc.List(r.Context(), actor.IsGlobalAdmin, allowed, limit, offset)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Unable to list realms")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleGetRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := h.adminSvc.AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "get_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}

	item, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		if errors.Is(err, realmentity.ErrRealmNotFound) {
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
			return
		}
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	w.Header().Set("ETag", formatVersionETag(item.Version))
	writeJSON(w, http.StatusOK, item)
}

type updateRealmRequest struct {
	Version     *int                  `json:"version"`
	DisplayName *string               `json:"display_name"`
	Status      *realmentity.Status   `json:"status"`
	Settings    *realmentity.Settings `json:"settings"`
	Theme       *realmentity.Theme    `json:"theme"`
}

func (h *Handler) handleUpdateRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := h.adminSvc.AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "update_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}

	var req updateRealmRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	// Disabling or re-enabling a realm is reserved to global administrators, as on /disable.
	if req.Status != nil {
		if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
			h.recordDenied(r, actor, "realm", realmID.String(), "update_realm_status")
			writeProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required to change the realm status")
			return
		}
	}

	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required for optimistic concurrency")
		return
	}
	if req.Settings != nil {
		if err := req.Settings.Validate(); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
		if err := realmusecase.ValidateClaimSettings(r.Context(), h.identitySvc, realmID, *req.Settings); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
	}

	updated, err := h.realmSvc.Update(r.Context(), "administrator", &actor.AdminID, outbound.RealmUpdateParams{
		ID:              realmID,
		ExpectedVersion: expectedVersion,
		DisplayName:     req.DisplayName,
		Status:          req.Status,
		Settings:        req.Settings,
		Theme:           req.Theme,
	})
	if err != nil {
		switch {
		case errors.Is(err, realmentity.ErrRealmNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realmentity.ErrRealmConflict):
			writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		default:
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}

	w.Header().Set("ETag", formatVersionETag(updated.Version))
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDisableRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", r.PathValue("id"), "disable_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}

	disabled, err := h.realmSvc.Disable(r.Context(), &actor.AdminID, realmID, expectedVersion)
	if err != nil {
		switch {
		case errors.Is(err, realmentity.ErrRealmNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realmentity.ErrRealmConflict):
			writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		default:
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to disable realm")
		}
		return
	}
	writeJSON(w, http.StatusOK, disabled)
}

func (h *Handler) handleDeleteRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", r.PathValue("id"), "delete_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}

	if err := h.realmSvc.Delete(r.Context(), &actor.AdminID, realmID, expectedVersion); err != nil {
		var depErr *realmentity.DependencyError
		switch {
		case errors.Is(err, realmentity.ErrRealmNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realmentity.ErrRealmConflict):
			writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		case errors.Is(err, realmentity.ErrRealmMustBeDisabled):
			writeProblem(w, r, http.StatusConflict, "realm_not_disabled", "Realm must be disabled before permanent deletion")
		case errors.As(err, &depErr):
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(ProblemDetail{
				Type:         "https://identra.dev/problems/realm_has_dependencies",
				Title:        http.StatusText(http.StatusConflict),
				Status:       http.StatusConflict,
				Detail:       depErr.Error(),
				Instance:     r.URL.Path,
				UsersCount:   &depErr.UsersCount,
				ClientsCount: &depErr.ClientsCount,
			})
		default:
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to delete realm")
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) recordDenied(r *http.Request, actor adminentity.SessionActor, resourceType, resourceID, action string) {
	if h.auditSvc == nil {
		return
	}
	_ = h.auditSvc.Record(r.Context(), auditentity.Event{
		EventType:    "admin.access.denied",
		ActorType:    "administrator",
		ActorID:      &actor.AdminID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Outcome:      auditentity.OutcomeDenied,
		Metadata:     map[string]any{"action": action},
	})
}

func decodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func extractExpectedVersion(ifMatch string, bodyVersion *int) (int, bool) {
	if ifMatch != "" {
		cleaned := strings.Trim(strings.TrimPrefix(strings.TrimSpace(ifMatch), "W/"), `"`)
		if v, err := strconv.Atoi(cleaned); err == nil && v > 0 {
			return v, true
		}
		return 0, false
	}
	if bodyVersion != nil && *bodyVersion > 0 {
		return *bodyVersion, true
	}
	return 0, false
}

func formatVersionETag(version int) string {
	return `"` + strconv.Itoa(version) + `"`
}

func parseIntQuery(r *http.Request, name string, fallback int) int {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ProblemDetail{
		Type:     "https://identra.dev/problems/" + code,
		Title:    http.StatusText(status),
		Status:   status,
		Detail:   detail,
		Instance: r.URL.Path,
	})
}
