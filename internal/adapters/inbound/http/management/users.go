package management

import (
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// sensitivePlaceholder replaces sensitive attribute values in every user the API returns.
const sensitivePlaceholder = "[SENSITIVE]"

func (h *Handler) registerUserRoutes() {
	h.mux.Handle("GET /api/v1/users", h.requirePermission(cliententity.PermissionUsersRead, h.listUsers))
	h.mux.Handle("GET /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersRead, h.getUser))
	h.mux.Handle("POST /api/v1/users", h.requirePermission(cliententity.PermissionUsersWrite, h.createUser))
	h.mux.Handle("PATCH /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersWrite, h.updateUser))
	h.mux.Handle("DELETE /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersWrite, h.deleteUser))
}

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request, p Principal) {
	users, err := h.deps.Identity.ListUsers(r.Context(), p.RealmID, parseIntQuery(r, "limit", 25), parseIntQuery(r, "offset", 0), true)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (h *Handler) getUser(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	u, err := h.deps.Identity.GetUser(r.Context(), p.RealmID, userID)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(u.Version))
	writeJSON(w, http.StatusOK, h.masked(r, p.RealmID, u))
}

type createUserRequest struct {
	Attributes    map[string]any `json:"attributes"`
	Password      string         `json:"password,omitempty"`
	EmailVerified bool           `json:"email_verified"`
}

type createUserResponse struct {
	identityentity.User
	VerificationEmailSent bool `json:"verification_email_sent"`
}

func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, p Principal) {
	var req createUserRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	if req.Password != "" {
		minLen := rl.Settings.PasswordMinLength
		if minLen == 0 {
			minLen = realmentity.DefaultSettings().PasswordMinLength
		}
		if len([]rune(req.Password)) < minLen {
			writeProblem(w, r, http.StatusBadRequest, "weak_password", fmt.Sprintf("Password must be at least %d characters", minLen))
			return
		}
	}
	created, err := h.deps.Identity.CreateUserWithOptions(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID,
		req.Attributes, req.Password, inbound.CreateUserOptions{EmailVerified: req.EmailVerified})
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	resp := createUserResponse{User: h.masked(r, p.RealmID, created)}
	if !created.EmailVerified() {
		resp.VerificationEmailSent = h.sendVerification(r, rl, created, p)
	}
	w.Header().Set("ETag", formatVersionETag(created.Version))
	w.Header().Set("Location", r.URL.Path+"/"+created.ID.String())
	writeJSON(w, http.StatusCreated, resp)
}

type updateUserRequest struct {
	Version       *int           `json:"version"`
	Attributes    map[string]any `json:"attributes"`
	EmailVerified *bool          `json:"email_verified,omitempty"`
}

// updateUser applies the same rules as the admin API: a changed e-mail address must be verified
// again unless the caller marks it verified in the same request.
func (h *Handler) updateUser(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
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
	before, err := h.deps.Identity.GetUser(r.Context(), p.RealmID, userID)
	if err != nil {
		writeIdentityError(w, r, err)
		return
	}
	updated := before
	if len(req.Attributes) > 0 || req.EmailVerified == nil {
		updated, err = h.deps.Identity.UpdateUserProfile(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, userID, expectedVersion, req.Attributes, false)
		if err != nil {
			writeIdentityError(w, r, err)
			return
		}
	} else if before.Version != expectedVersion {
		writeIdentityError(w, r, identityentity.ErrUserConflict)
		return
	}

	rl, rlErr := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	emailChanged := rlErr == nil && identityusecase.EmailChanged(before, updated, rl.Settings.RecoveryEmailAttribute)
	verified := updated.EmailVerified() && !emailChanged
	if req.EmailVerified != nil {
		verified = *req.EmailVerified
	}
	if verified != updated.EmailVerified() {
		if updated, err = h.deps.Identity.SetEmailVerified(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, userID, verified); err != nil {
			writeIdentityError(w, r, err)
			return
		}
	}
	if emailChanged && !verified {
		h.sendVerification(r, rl, updated, p)
	}
	w.Header().Set("ETag", formatVersionETag(updated.Version))
	writeJSON(w, http.StatusOK, h.masked(r, p.RealmID, updated))
}

func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	if err := h.deps.Identity.DeleteUser(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, userID, expectedVersion); err != nil {
		writeIdentityError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// sendVerification e-mails a verification link when the realm and the instance allow it. A
// failure is logged: the user exists either way and the link can be sent again later.
func (h *Handler) sendVerification(r *http.Request, rl realmentity.Realm, u identityentity.User, p Principal) bool {
	if h.deps.Verification == nil || !h.deps.Verification.CanSend(rl) || identityusecase.EmailAddress(u, rl.Settings.RecoveryEmailAttribute) == "" {
		return false
	}
	if err := h.deps.Verification.SendVerification(r.Context(), rl, u, auditentity.ActorClient, &p.ClientRefID, ""); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "send verification e-mail failed", "realm_id", rl.ID, "error", err)
		return false
	}
	return true
}

// masked returns u with its sensitive attributes (per the published schema) replaced. Without a
// published schema there is nothing marked sensitive to hide.
func (h *Handler) masked(r *http.Request, realmID uuid.UUID, u identityentity.User) identityentity.User {
	sv, err := h.deps.Identity.GetPublishedSchema(r.Context(), realmID)
	if err != nil || u.Attributes == nil {
		return u
	}
	var attrs map[string]any
	for _, def := range sv.Definition.Attributes {
		if _, present := u.Attributes[def.Name]; def.Sensitive && present {
			if attrs == nil {
				attrs = maps.Clone(u.Attributes)
			}
			attrs[def.Name] = sensitivePlaceholder
		}
	}
	if attrs != nil {
		u.Attributes = attrs
	}
	return u
}

func pathUUID(w http.ResponseWriter, r *http.Request, name, detail string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", detail)
		return uuid.Nil, false
	}
	return id, true
}

func writeIdentityError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, identityentity.ErrUserNotFound):
		writeProblem(w, r, http.StatusNotFound, "not_found", "User not found")
	case errors.Is(err, identityentity.ErrDuplicateAttribute):
		writeProblem(w, r, http.StatusConflict, "duplicate_attribute", "Unique attribute value already exists in realm")
	case errors.Is(err, identityentity.ErrUserConflict):
		writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "User was modified concurrently")
	case errors.Is(err, identityentity.ErrSchemaNotPublished):
		writeProblem(w, r, http.StatusPreconditionFailed, "schema_not_published", "Realm has no published user schema")
	case errors.Is(err, identityentity.ErrInvalidUserAttributes), errors.Is(err, identityentity.ErrProfileTooLarge), errors.Is(err, identityentity.ErrAttributeNotEditable):
		writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	default:
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Operation failed")
	}
}
