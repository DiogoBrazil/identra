package management

import (
	"net/http"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func (h *Handler) registerUserRoutes() {
	h.mux.Handle("GET /api/v1/users", h.requirePermission(cliententity.PermissionUsersRead, h.listUsers))
	h.mux.Handle("GET /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersRead, h.getUser))
	h.mux.Handle("POST /api/v1/users", h.requirePermission(cliententity.PermissionUsersWrite, h.createUser))
	h.mux.Handle("PATCH /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersWrite, h.updateUser))
	h.mux.Handle("DELETE /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersWrite, h.deleteUser))
}

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request, p Principal) {
	limit, ok := httpapi.PageLimit(w, r)
	if !ok {
		return
	}

	users, err := h.deps.Identity.ListUsers(r.Context(), p.RealmID, limit, httpapi.IntQuery(r, "offset", 0), true)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list users")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (h *Handler) getUser(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	u, err := h.deps.Identity.GetUser(r.Context(), p.RealmID, userID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	masked, ok := h.masked(w, r, p.RealmID, u)
	if !ok {
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(u.Version))
	httpapi.WriteJSON(w, http.StatusOK, masked)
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
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	created, err := h.deps.Identity.CreateUserWithOptions(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID,
		req.Attributes, req.Password, inbound.CreateUserOptions{EmailVerified: req.EmailVerified})
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	masked, ok := h.masked(w, r, p.RealmID, created)
	if !ok {
		return
	}
	resp := createUserResponse{User: masked}
	if !created.EmailVerified() {
		resp.VerificationEmailSent = h.sendVerification(r, rl, created, p)
	}
	w.Header().Set("ETag", httpapi.VersionETag(created.Version))
	w.Header().Set("Location", r.URL.Path+"/"+created.ID.String())
	httpapi.WriteJSON(w, http.StatusCreated, resp)
}

type updateUserRequest struct {
	Version       *int           `json:"version"`
	Attributes    map[string]any `json:"attributes"`
	EmailVerified *bool          `json:"email_verified,omitempty"`
}

// updateUser changes a user; a changed e-mail address must be verified again unless the caller
// marks it verified in the same request.
func (h *Handler) updateUser(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	var req updateUserRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required")
		return
	}
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	res, err := h.deps.Identity.UpdateUser(r.Context(), rl, auditentity.ActorClient, &p.ClientRefID, userID, expectedVersion,
		inbound.UserUpdate{Attributes: req.Attributes, EmailVerified: req.EmailVerified})
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	updated := res.User
	masked, ok := h.masked(w, r, p.RealmID, updated)
	if !ok {
		return
	}
	if res.VerificationNeeded {
		h.sendVerification(r, rl, updated, p)
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, masked)
}

func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	if err := h.deps.Identity.DeleteUser(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, userID, expectedVersion); err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// sendVerification e-mails a verification link when the realm and the instance allow it. A
// failure is logged: the user exists either way and the link can be sent again later.
func (h *Handler) sendVerification(r *http.Request, rl realmentity.Realm, u identityentity.User, p Principal) bool {
	if h.deps.Verification == nil {
		return false
	}
	sent, err := h.deps.Verification.SendIfDeliverable(r.Context(), rl, u, auditentity.ActorClient, &p.ClientRefID)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "send verification e-mail failed", "realm_id", rl.ID, "error", err)
	}
	return sent
}

func (h *Handler) masked(w http.ResponseWriter, r *http.Request, realmID uuid.UUID, u identityentity.User) (identityentity.User, bool) {
	sv, err := h.deps.Identity.GetPublishedSchema(r.Context(), realmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load user schema")
		return identityentity.User{}, false
	}
	return u.Masked(sv.Definition), true
}

func pathUUID(w http.ResponseWriter, r *http.Request, name, detail string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", detail)
		return uuid.Nil(), false
	}
	return id, true
}
