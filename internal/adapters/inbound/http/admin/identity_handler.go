package adminhttp

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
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
	mux.Handle("POST /api/v1/admin/realms/{id}/users/{user_id}/send-verification", h.requireAuth(true, h.handleSendVerification))
	mux.Handle("GET /api/v1/admin/realms/{id}/users/{user_id}/avatar", h.requireAuth(false, h.handleGetUserAvatar))
	mux.Handle("PUT /api/v1/admin/realms/{id}/users/{user_id}/avatar", h.requireAuth(true, h.handlePutUserAvatar))
	mux.Handle("DELETE /api/v1/admin/realms/{id}/users/{user_id}/avatar", h.requireAuth(true, h.handleDeleteUserAvatar))
}

func (h *Handler) authorizeRealmAccess(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor, action string) (uuid.UUID, bool) {
	if h.identitySvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Identity service not configured")
		return uuid.Nil(), false
	}
	return h.authorizedRealmID(w, r, actor, action)
}

func (h *Handler) handleGetPublishedSchema(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "get_user_schema")
	if !ok {
		return
	}
	sv, err := h.identitySvc.GetPublishedSchema(r.Context(), realmID)
	if err != nil {
		if errors.Is(err, identityentity.ErrSchemaNotPublished) {
			httpapi.WriteProblem(w, r, http.StatusNotFound, "schema_not_published", "Realm has no published user schema")
			return
		}
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load user schema")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, sv)
}

func (h *Handler) handleCreateSchemaDraft(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "create_user_schema_draft")
	if !ok {
		return
	}
	var def identityentity.SchemaDefinition
	if err := httpapi.DecodeStrictJSON(r, &def); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	draft, err := h.identitySvc.CreateSchemaDraft(r.Context(), realmID, &actor.AdminID, def)
	if err != nil {
		switch {
		case errors.Is(err, identityentity.ErrInvalidSchemaDefinition), errors.Is(err, identityentity.ErrReservedAttributeName):
			httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_schema", err.Error())
		default:
			httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to create schema draft")
		}
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, draft)
}

func (h *Handler) handlePublishSchema(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "publish_user_schema")
	if !ok {
		return
	}
	ver, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || ver < 1 {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_version", "Invalid schema version number")
		return
	}

	published, impact, err := h.identitySvc.PublishSchema(r.Context(), realmID, &actor.AdminID, ver)
	if err != nil {
		var blocked *identityentity.BlockingAttributesError
		var dup *identityentity.DuplicateAttributeError
		switch {
		case errors.As(err, &blocked):
			doc := httpapi.NewProblem(r, http.StatusConflict, "schema_conflict", blocked.Error())
			doc.BlockingAttributes = blocked.Names
			httpapi.WriteProblemDocument(w, http.StatusConflict, doc)
		case errors.As(err, &dup):
			doc := httpapi.NewProblem(r, http.StatusConflict, "schema_conflict", dup.Error())
			doc.Attribute = dup.AttributeName
			doc.AttributeLabel = dup.AttributeLabel
			doc.ValidationCode = "duplicate_attribute"
			httpapi.WriteProblemDocument(w, http.StatusConflict, doc)
		case errors.Is(err, identityentity.ErrSchemaNotFound):
			httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Schema draft not found")
		case errors.Is(err, identityentity.ErrSchemaVersionConflict), errors.Is(err, identityentity.ErrIncompatibleSchemaChange), errors.Is(err, identityentity.ErrDuplicateAttribute):
			httpapi.WriteProblem(w, r, http.StatusConflict, "schema_conflict", err.Error())
		default:
			httpapi.WriteProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		}
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{
		"schema": published,
		"impact": impact,
	})
}

type createUserRequest struct {
	Attributes map[string]any `json:"attributes"`
	Password   string         `json:"password,omitempty"`
	// EmailVerified creates the user with the e-mail already verified. Otherwise a verification
	// link is e-mailed when the instance can deliver it. Where the login is the e-mail, the user signs
	// in only after using it.
	EmailVerified bool `json:"email_verified"`
}

type createUserResponse struct {
	identityentity.User
	VerificationEmailSent bool `json:"verification_email_sent"`
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "create_user")
	if !ok {
		return
	}
	var req createUserRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	created, err := h.identitySvc.CreateUserWithOptions(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, req.Attributes, req.Password,
		inbound.CreateUserOptions{EmailVerified: req.EmailVerified})
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	resp := createUserResponse{User: created}
	if !created.EmailVerified() {
		resp.VerificationEmailSent = h.sendVerification(r, h.realmOrBare(r, realmID), created, actor)
	}
	w.Header().Set("ETag", httpapi.VersionETag(created.Version))
	httpapi.WriteJSON(w, http.StatusCreated, resp)
}

// realmOrBare loads the realm, or returns one with only its ID (no e-mail rules apply) when the
// realm service is missing or the lookup fails.
func (h *Handler) realmOrBare(r *http.Request, realmID uuid.UUID) realmentity.Realm {
	if h.realmSvc != nil {
		if rl, err := h.realmSvc.GetByID(r.Context(), realmID); err == nil {
			return rl
		}
	}
	return realmentity.Realm{ID: realmID}
}

// sendVerification e-mails a verification link to u when the realm and instance allow it. Failures
// are logged: the user exists either way and the administrator can resend the link later.
func (h *Handler) sendVerification(r *http.Request, rl realmentity.Realm, u identityentity.User, actor adminentity.SessionActor) bool {
	if h.verifySvc == nil {
		return false
	}
	sent, err := h.verifySvc.SendIfDeliverable(r.Context(), rl, u, auditentity.ActorAdministrator, &actor.AdminID)
	if err != nil {
		slog.ErrorContext(r.Context(), "send verification e-mail failed", "realm_id", rl.ID, "error", err)
	}
	return sent
}

func (h *Handler) handleSendVerification(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "send_user_verification")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	u, err := h.identitySvc.GetUser(r.Context(), realmID, userID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	if u.EmailVerified() {
		httpapi.WriteProblem(w, r, http.StatusConflict, "already_verified", "User e-mail is already verified")
		return
	}
	if h.verifySvc == nil || h.realmSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "verification_unavailable", "E-mail delivery is not configured")
		return
	}
	rl, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	switch err := h.verifySvc.SendVerification(r.Context(), rl, u, auditentity.ActorAdministrator, &actor.AdminID, ""); {
	case errors.Is(err, authentity.ErrVerificationUnavailable):
		httpapi.WriteProblem(w, r, http.StatusPreconditionFailed, "verification_unavailable", "Realm has no e-mail attribute or the instance has no SMTP configured")
	case errors.Is(err, authentity.ErrNoEmailAddress):
		httpapi.WriteProblem(w, r, http.StatusUnprocessableEntity, "no_email_address", "User has no e-mail address")
	case err != nil:
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to send verification e-mail")
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "list_users")
	if !ok {
		return
	}
	limit, ok := httpapi.PageLimit(w, r)
	if !ok {
		return
	}

	offset := httpapi.IntQuery(r, "offset", 0)
	users, err := h.identitySvc.ListUsers(r.Context(), realmID, limit, offset, true)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list users")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (h *Handler) handleGetUser(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "get_user")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	u, err := h.identitySvc.GetUser(r.Context(), realmID, userID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(u.Version))
	httpapi.WriteJSON(w, http.StatusOK, u)
}

type updateUserRequest struct {
	Version    *int           `json:"version"`
	Attributes map[string]any `json:"attributes"`
	// EmailVerified, when present, marks the e-mail verified or unverified.
	EmailVerified *bool `json:"email_verified,omitempty"`
}

func (h *Handler) handleUpdateUser(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "update_user")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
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

	if h.realmSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Realm service unavailable")
		return
	}
	rl, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	res, err := h.identitySvc.UpdateUser(r.Context(), rl, auditentity.ActorAdministrator, &actor.AdminID, userID, expectedVersion,
		inbound.UserUpdate{Attributes: req.Attributes, EmailVerified: req.EmailVerified})
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	updated := res.User
	if res.VerificationNeeded {
		h.sendVerification(r, rl, updated, actor)
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "delete_user")
	if !ok {
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}

	if err := h.identitySvc.DeleteUser(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, userID, expectedVersion); err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleGetUserAvatar(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "get_user_avatar")
	if !ok {
		return
	}
	if h.userAvatarSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusNotFound, "avatar_not_found", "User has no profile photo")
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	avatar, err := h.userAvatarSvc.GetUserAvatar(r.Context(), realmID, userID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	etag := `"` + avatar.SHA256 + `"`
	hdr := w.Header()
	hdr.Set("ETag", etag)
	hdr.Set("Cache-Control", "private, no-cache")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hdr.Set("Content-Disposition", `inline; filename="avatar.png"`)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", avatar.ContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(avatar.Data)))
	_, _ = w.Write(avatar.Data)
}

func (h *Handler) handlePutUserAvatar(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "update_user_avatar")
	if !ok {
		return
	}
	if h.userAvatarSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "User avatar service not configured")
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required for optimistic concurrency")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, identityentity.MaxAvatarUploadBytes+1))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) || len(raw) > identityentity.MaxAvatarUploadBytes {
		httpapi.WriteIdentityError(w, r, identityentity.ErrAvatarTooLarge)
		return
	}
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Unable to read the uploaded image")
		return
	}
	updated, err := h.userAvatarSvc.SetUserAvatar(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, userID, expectedVersion, raw, false)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteUserAvatar(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeRealmAccess(w, r, actor, "delete_user_avatar")
	if !ok {
		return
	}
	if h.userAvatarSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "User avatar service not configured")
		return
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required for optimistic concurrency")
		return
	}
	updated, err := h.userAvatarSvc.RemoveUserAvatar(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, userID, expectedVersion, false)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
}
