package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/auth"
	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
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

// Handler exposes the versioned administrative REST API under /api/v1/admin.
type Handler struct {
	adminSvc     *Service
	realmSvc     *realm.Service
	identitySvc  *identity.Service
	clientSvc    *client.Service
	auditSvc     *audit.Service
	keyRepo      crypto.KeyStoreRepository
	cipher       *crypto.EnvelopeCipher
	cookieSecure bool
	authSvc      *auth.Service
	verifySvc    *auth.VerificationService
	serverInfo   ServerInfo
}

// SetVerificationService enables verification e-mails for users created or changed by administrators.
func (h *Handler) SetVerificationService(svc *auth.VerificationService) {
	h.verifySvc = svc
}

// NewHandler constructs the admin API HTTP handler.
func NewHandler(adminSvc *Service, realmSvc *realm.Service, identitySvc *identity.Service, clientSvc *client.Service, auditSvc *audit.Service, cookieSecure bool) *Handler {
	return &Handler{
		adminSvc:     adminSvc,
		realmSvc:     realmSvc,
		identitySvc:  identitySvc,
		clientSvc:    clientSvc,
		auditSvc:     auditSvc,
		cookieSecure: cookieSecure,
	}
}

// RegisterRoutes mounts all /api/v1/admin endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/admin/auth/login", h.handleLogin)
	mux.Handle("POST /api/v1/admin/auth/logout", h.requireAuth(true, h.handleLogout))
	mux.Handle("GET /api/v1/admin/auth/me", h.requireAuth(false, h.handleMe))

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

func (h *Handler) requireAuth(requireCSRF bool, next func(http.ResponseWriter, *http.Request, SessionActor)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(AdminSessionCookieName)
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
			if !VerifyCSRF(actor, r.Header.Get("X-CSRF-Token")) {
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

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	res, err := h.adminSvc.Authenticate(r.Context(), req.Email, req.Password, req.TOTPCode)
	if err != nil {
		switch {
		case errors.Is(err, ErrMFARequired):
			writeProblem(w, r, http.StatusUnauthorized, "mfa_required", "TOTP verification code required")
		case errors.Is(err, ErrInvalidMFACode), errors.Is(err, ErrInvalidCredentials):
			writeProblem(w, r, http.StatusUnauthorized, "invalid_credentials", "Invalid email, password, or MFA code")
		default:
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Authentication failed")
		}
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     AdminSessionCookieName,
		Value:    res.RawSessionToken,
		Path:     "/api/v1/admin",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(AdminSessionTTL.Seconds()),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"actor":      res.Actor,
		"csrf_token": res.RawCSRFToken,
	})
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	_ = h.adminSvc.Logout(r.Context(), actor)
	http.SetCookie(w, &http.Cookie{
		Name:     AdminSessionCookieName,
		Value:    "",
		Path:     "/api/v1/admin",
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleMe(w http.ResponseWriter, _ *http.Request, actor SessionActor) {
	writeJSON(w, http.StatusOK, actor)
}

type createRealmRequest struct {
	Slug        string         `json:"slug"`
	DisplayName string         `json:"display_name"`
	Settings    realm.Settings `json:"settings"`
	Theme       realm.Theme    `json:"theme"`
}

func (h *Handler) handleCreateRealm(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if err := AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "realm", "", "create_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}

	var req createRealmRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	created, err := h.realmSvc.Create(r.Context(), &actor.AdminID, realm.CreateParams{
		Slug:        req.Slug,
		DisplayName: req.DisplayName,
		Settings:    req.Settings,
		Theme:       req.Theme,
	})
	if err != nil {
		switch {
		case errors.Is(err, realm.ErrRealmConflict):
			writeProblem(w, r, http.StatusConflict, "realm_conflict", "Realm slug already exists")
		case errors.Is(err, realm.ErrInvalidSlug), errors.Is(err, realm.ErrSlugReserved),
			errors.Is(err, realm.ErrInvalidSettings), errors.Is(err, realm.ErrInvalidTheme),
			errors.Is(err, realm.ErrInvalidLogo):
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		default:
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}

	w.Header().Set("ETag", formatVersionETag(created.Version))
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleListRealms(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	limit := parseIntQuery(r, "limit", 25)
	offset := parseIntQuery(r, "offset", 0)

	var allowed []uuid.UUID
	if !actor.IsGlobalAdmin {
		allowed = actor.RealmIDs
		if allowed == nil {
			allowed = []uuid.UUID{}
		}
	}
	items, err := h.realmSvc.List(r.Context(), allowed, limit, offset)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Unable to list realms")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleGetRealm(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "get_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}

	item, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		if errors.Is(err, realm.ErrRealmNotFound) {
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
	Version     *int            `json:"version"`
	DisplayName *string         `json:"display_name"`
	Status      *realm.Status   `json:"status"`
	Settings    *realm.Settings `json:"settings"`
	Theme       *realm.Theme    `json:"theme"`
}

func (h *Handler) handleUpdateRealm(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "update_realm")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}

	var req updateRealmRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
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
		if err := h.validateRealmClaimSettings(r.Context(), realmID, *req.Settings); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
	}

	updated, err := h.realmSvc.Update(r.Context(), &actor.AdminID, realm.UpdateParams{
		ID:              realmID,
		ExpectedVersion: expectedVersion,
		DisplayName:     req.DisplayName,
		Status:          req.Status,
		Settings:        req.Settings,
		Theme:           req.Theme,
	})
	if err != nil {
		switch {
		case errors.Is(err, realm.ErrRealmNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realm.ErrRealmConflict):
			writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		default:
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}

	w.Header().Set("ETag", formatVersionETag(updated.Version))
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDisableRealm(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if err := AuthorizeGlobal(actor); err != nil {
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
		case errors.Is(err, realm.ErrRealmNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realm.ErrRealmConflict):
			writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		default:
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to disable realm")
		}
		return
	}
	writeJSON(w, http.StatusOK, disabled)
}

func (h *Handler) handleDeleteRealm(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if err := AuthorizeGlobal(actor); err != nil {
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
		var depErr *realm.DependencyError
		switch {
		case errors.Is(err, realm.ErrRealmNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		case errors.Is(err, realm.ErrRealmConflict):
			writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
		case errors.Is(err, realm.ErrRealmMustBeDisabled):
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

func (h *Handler) recordDenied(r *http.Request, actor SessionActor, resourceType, resourceID, action string) {
	if h.auditSvc == nil {
		return
	}
	_ = h.auditSvc.Record(r.Context(), audit.Event{
		EventType:    "admin.access.denied",
		ActorType:    "administrator",
		ActorID:      &actor.AdminID,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Outcome:      audit.OutcomeDenied,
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
