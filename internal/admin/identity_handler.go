package admin

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

func (h *Handler) registerIdentityRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/realms/{id}/user-schema", h.requireAuth(false, h.handleGetPublishedSchema))
	mux.Handle("POST /api/v1/admin/realms/{id}/user-schema/drafts", h.requireAuth(true, h.handleCreateSchemaDraft))
	mux.Handle("POST /api/v1/admin/realms/{id}/user-schema/drafts/{version}/publish", h.requireAuth(true, h.handlePublishSchema))

	mux.Handle("POST /api/v1/admin/realms/{id}/users", h.requireAuth(true, h.handleCreateUser))
	mux.Handle("GET /api/v1/admin/realms/{id}/users", h.requireAuth(false, h.handleListUsers))
	mux.Handle("GET /api/v1/admin/realms/{id}/users/{user_id}", h.requireAuth(false, h.handleGetUser))
	mux.Handle("PATCH /api/v1/admin/realms/{id}/users/{user_id}", h.requireAuth(true, h.handleUpdateUser))
	mux.Handle("DELETE /api/v1/admin/realms/{id}/users/{user_id}", h.requireAuth(true, h.handleDeleteUser))
}

func (h *Handler) authorizeRealmAccess(w http.ResponseWriter, r *http.Request, actor SessionActor, action string) (uuid.UUID, bool) {
	if h.identitySvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Identity service not configured")
		return uuid.Nil, false
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return uuid.Nil, false
	}
	if err := AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), action)
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return uuid.Nil, false
	}
	return realmID, true
}

func (h *Handler) handleGetPublishedSchema(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "get_user_schema")
	if !ok {
		return
	}
	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), realmID)
	if err != nil {
		if errors.Is(err, identity.ErrSchemaNotPublished) {
			writeProblem(w, r, http.StatusNotFound, "schema_not_published", "Realm has no published user schema")
			return
		}
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load user schema")
		return
	}
	writeJSON(w, http.StatusOK, sv)
}

func (h *Handler) handleCreateSchemaDraft(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "create_user_schema_draft")
	if !ok {
		return
	}
	var def identity.SchemaDefinition
	if err := decodeStrictJSON(r, &def); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	draft, err := h.identitySvc.CreateSchemaDraft(r.Context(), realmID, &actor.AdminID, def)
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrInvalidSchemaDefinition), errors.Is(err, identity.ErrReservedAttributeName):
			writeProblem(w, r, http.StatusBadRequest, "invalid_schema", err.Error())
		default:
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to create schema draft")
		}
		return
	}
	writeJSON(w, http.StatusCreated, draft)
}

func (h *Handler) handlePublishSchema(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "publish_user_schema")
	if !ok {
		return
	}
	ver, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || ver < 1 {
		writeProblem(w, r, http.StatusBadRequest, "invalid_version", "Invalid schema version number")
		return
	}

	published, impact, err := h.identitySvc.PublishSchema(r.Context(), realmID, &actor.AdminID, ver)
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrSchemaNotFound):
			writeProblem(w, r, http.StatusNotFound, "not_found", "Schema draft not found")
		case errors.Is(err, identity.ErrSchemaVersionConflict), errors.Is(err, identity.ErrIncompatibleSchemaChange), errors.Is(err, identity.ErrDuplicateAttribute):
			writeProblem(w, r, http.StatusConflict, "schema_conflict", err.Error())
		default:
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema": published,
		"impact": impact,
	})
}

type createUserRequest struct {
	Attributes map[string]any `json:"attributes"`
	Password   string         `json:"password,omitempty"`
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "create_user")
	if !ok {
		return
	}
	var req createUserRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	if req.Password != "" && h.realmSvc != nil {
		rl, err := h.realmSvc.GetByID(r.Context(), realmID)
		if err != nil {
			if errors.Is(err, realm.ErrRealmNotFound) {
				writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
				return
			}
			writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to verify realm policy")
			return
		}
		minLen := rl.Settings.PasswordMinLength
		if minLen == 0 {
			minLen = realm.DefaultSettings().PasswordMinLength
		}
		if len([]rune(req.Password)) < minLen {
			writeProblem(w, r, http.StatusBadRequest, "weak_password", fmt.Sprintf("Password must be at least %d characters", minLen))
			return
		}
	}

	created, err := h.identitySvc.CreateUser(r.Context(), realmID, "administrator", &actor.AdminID, req.Attributes, req.Password)
	if err != nil {
		h.writeIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(created.Version))
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "list_users")
	if !ok {
		return
	}
	limit := parseIntQuery(r, "limit", 25)
	offset := parseIntQuery(r, "offset", 0)
	users, err := h.identitySvc.ListUsers(r.Context(), realmID, limit, offset, true)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (h *Handler) handleGetUser(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "get_user")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	u, err := h.identitySvc.GetUser(r.Context(), realmID, userID)
	if err != nil {
		h.writeIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(u.Version))
	writeJSON(w, http.StatusOK, u)
}

type updateUserRequest struct {
	Version    *int           `json:"version"`
	Attributes map[string]any `json:"attributes"`
}

func (h *Handler) handleUpdateUser(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "update_user")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	var req updateUserRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required")
		return
	}

	updated, err := h.identitySvc.UpdateUserProfile(r.Context(), realmID, "administrator", &actor.AdminID, userID, expectedVersion, req.Attributes, false)
	if err != nil {
		h.writeIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(updated.Version))
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "delete_user")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}

	if err := h.identitySvc.DeleteUser(r.Context(), realmID, &actor.AdminID, userID, expectedVersion); err != nil {
		h.writeIdentityError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) writeIdentityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		writeProblem(w, r, http.StatusNotFound, "not_found", "User not found")
	case errors.Is(err, identity.ErrDuplicateAttribute):
		writeProblem(w, r, http.StatusConflict, "duplicate_attribute", "Unique attribute value already exists in realm")
	case errors.Is(err, identity.ErrUserConflict):
		writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "User was modified concurrently")
	case errors.Is(err, identity.ErrSchemaNotPublished):
		writeProblem(w, r, http.StatusPreconditionFailed, "schema_not_published", "Realm has no published user schema")
	case errors.Is(err, identity.ErrInvalidUserAttributes), errors.Is(err, identity.ErrProfileTooLarge), errors.Is(err, identity.ErrAttributeNotEditable):
		writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	default:
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Operation failed")
	}
}
