package management

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func (h *Handler) registerUserRoutes() {
	h.mux.Handle("GET /api/v1/users", h.requirePermission(cliententity.PermissionUsersRead, h.listUsers))
	h.mux.Handle("GET /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersRead, h.getUser))
	h.mux.Handle("GET /api/v1/users/{user_id}/avatar", h.requirePermission(cliententity.PermissionUsersRead, h.getUserAvatar))
	h.mux.Handle("POST /api/v1/users", h.requirePermission(cliententity.PermissionUsersWrite, h.createUser))
	h.mux.Handle("PATCH /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersWrite, h.updateUser))
	h.mux.Handle("DELETE /api/v1/users/{user_id}", h.requirePermission(cliententity.PermissionUsersWrite, h.deleteUser))
	h.mux.Handle("POST /api/v1/users/{user_id}/send-invite", h.requirePermission(cliententity.PermissionUsersWrite, h.sendInvite))
	h.mux.Handle("POST /api/v1/users/{user_id}/sessions/revoke", h.requirePermission(cliententity.PermissionUsersWrite, h.revokeUserSessions))
}

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.URL.Query().Has("email") {
		h.findUserByEmail(w, r, p)
		return
	}
	limit, ok := httpapi.PageLimit(w, r)
	if !ok {
		return
	}

	users, err := h.deps.Identity.ListUsers(r.Context(), p.RealmID, limit, httpapi.IntQuery(r, "offset", 0), true)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list users")
		return
	}
	if hasAvatarToken(users) {
		sv, err := h.deps.Identity.GetPublishedSchema(r.Context(), p.RealmID)
		if err != nil {
			httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load user schema")
			return
		}
		for i := range users {
			users[i] = decorateUser(r, sv.Definition, users[i])
		}
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (h *Handler) getUserAvatar(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	if h.deps.UserAvatars == nil {
		httpapi.WriteProblem(w, r, http.StatusNotFound, "avatar_not_found", "User has no profile photo")
		return
	}
	avatar, err := h.deps.UserAvatars.GetUserAvatar(r.Context(), p.RealmID, userID)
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
	if match := r.Header.Get("If-None-Match"); match != "" && (match == etag || match == "*") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", avatar.ContentType)
	hdr.Set("Content-Length", strconv.Itoa(len(avatar.Data)))
	_, _ = w.Write(avatar.Data)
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
	return decorateUser(r, sv.Definition, u.Masked(sv.Definition)), true
}

func hasAvatarToken(users []identityentity.User) bool {
	for _, u := range users {
		if u.Avatar != nil && u.Avatar.PublicToken != "" {
			return true
		}
	}
	return false
}

func decorateUser(r *http.Request, def identityentity.SchemaDefinition, u identityentity.User) identityentity.User {
	if u.Avatar == nil || u.Avatar.PublicToken == "" {
		return u
	}
	attr, ok := def.AvatarAttribute()
	if !ok || !attr.PublicURL {
		return u
	}
	rc, ok := oidcentity.RealmFromContext(r.Context())
	if !ok || rc.Issuer == "" {
		return u
	}
	av := *u.Avatar
	av.URL = identityentity.AvatarPublicURL(rc.Issuer, av.PublicToken)
	u.Avatar = &av
	return u
}

// maxEmailLookupLen bounds the address accepted by the e-mail lookup (RFC 5321 path limit).
const maxEmailLookupLen = 320

// findUserByEmail serves GET /api/v1/users?email=: the users whose account e-mail is the given
// address, so zero or one. The realm's e-mail attribute must be a login identifier, which keeps
// it unique and indexed. The address travels in the query string: keep queries out of access logs.
func (h *Handler) findUserByEmail(w http.ResponseWriter, r *http.Request, p Principal) {
	query := r.URL.Query()
	if len(query) != 1 || len(query["email"]) != 1 {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "email must be the only query parameter and appear once")
		return
	}
	email := strings.TrimSpace(query.Get("email"))
	if email == "" || len(email) > maxEmailLookupLen {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "email must be a non-empty address")
		return
	}
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	sv, err := h.deps.Identity.GetPublishedSchema(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	attr := rl.Settings.RecoveryEmailAttribute
	if !isLoginIdentifier(sv.Definition, attr) {
		httpapi.WriteProblem(w, r, http.StatusPreconditionFailed, "email_lookup_unavailable", "The realm e-mail attribute is not a login identifier")
		return
	}
	items := []identityentity.User{}
	u, err := h.deps.Identity.LookupByLoginIdentifier(r.Context(), p.RealmID, email)
	switch {
	case errors.Is(err, identityentity.ErrUserNotFound):
	case err != nil:
		h.deps.Logger.ErrorContext(r.Context(), "user e-mail lookup failed", "realm_id", p.RealmID, "error", err)
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to look up user")
		return
	default:
		// Another login identifier may hold the same text; only the e-mail attribute counts.
		if stored, _ := u.Attributes[attr].(string); strings.EqualFold(strings.TrimSpace(stored), email) {
			items = append(items, decorateUser(r, sv.Definition, u.Masked(sv.Definition)))
		}
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func isLoginIdentifier(def identityentity.SchemaDefinition, name string) bool {
	if name == "" {
		return false
	}
	for _, attr := range def.Attributes {
		if attr.Name == name {
			return attr.LoginIdentifier
		}
	}
	return false
}

// Deliveries reported by sendInvite.
const (
	deliveryEmailVerification = "email_verification"
	deliveryPasswordReset     = "password_reset"
)

type sendInviteResponse struct {
	Delivery string `json:"delivery"`
}

// sendInvite e-mails a user a link to finish setting up the account: the verification link,
// which also sets the first password, while the e-mail is unverified, and a password reset link
// afterwards. Each user has the same per-user limit as the self-service resend and reset flows.
func (h *Handler) sendInvite(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	u, err := h.deps.Identity.GetUser(r.Context(), p.RealmID, userID)
	if err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	if !u.Enabled {
		httpapi.WriteProblem(w, r, http.StatusConflict, "user_disabled", "User is disabled")
		return
	}
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	delivery, policy := deliveryEmailVerification, outbound.PolicyAuthVerifyResend
	if u.EmailVerified() {
		delivery, policy = deliveryPasswordReset, outbound.PolicyAuthRecoveryUser
	}
	if !h.allowUserMail(w, r, policy, p.RealmID, u.ID) {
		return
	}
	switch delivery {
	case deliveryPasswordReset:
		if h.deps.Recovery == nil {
			err = authentity.ErrRecoveryUnavailable
		} else {
			err = h.deps.Recovery.SendPasswordReset(r.Context(), rl, u, auditentity.ActorClient, &p.ClientRefID)
		}
	default:
		if h.deps.Verification == nil {
			err = authentity.ErrVerificationUnavailable
		} else {
			err = h.deps.Verification.SendVerification(r.Context(), rl, u, auditentity.ActorClient, &p.ClientRefID, "")
		}
	}
	switch {
	case errors.Is(err, authentity.ErrVerificationUnavailable):
		httpapi.WriteProblem(w, r, http.StatusPreconditionFailed, "verification_unavailable", "Realm has no e-mail attribute or the instance has no SMTP configured")
	case errors.Is(err, authentity.ErrRecoveryUnavailable):
		httpapi.WriteProblem(w, r, http.StatusPreconditionFailed, "password_reset_unavailable", "Password reset by e-mail is disabled for the realm or the instance has no SMTP configured")
	case errors.Is(err, authentity.ErrNoEmailAddress):
		httpapi.WriteProblem(w, r, http.StatusUnprocessableEntity, "no_email_address", "User has no e-mail address")
	case err != nil:
		h.deps.Logger.ErrorContext(r.Context(), "send invite failed", "realm_id", p.RealmID, "delivery", delivery, "error", err)
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to send the e-mail")
	default:
		httpapi.WriteJSON(w, http.StatusAccepted, sendInviteResponse{Delivery: delivery})
	}
}

// allowUserMail applies a per-user e-mail limit and answers the request when it is exceeded.
func (h *Handler) allowUserMail(w http.ResponseWriter, r *http.Request, policy outbound.RateLimitPolicy, realmID, userID uuid.UUID) bool {
	if h.deps.Limiter == nil {
		return true
	}
	dec, err := h.deps.Limiter.Allow(r.Context(), policy, realmID, outbound.RateLimitSubject{Dimension: outbound.DimUser, Key: userID.String()})
	if err != nil {
		httpapi.WriteRateLimitUnavailable(w, r)
		return false
	}
	if !dec.Allowed {
		httpapi.WriteRateLimited(w, r, dec.RetryAfter, "Too many e-mails for this user; retry later")
		return false
	}
	return true
}

// revokeUserSessions ends every session of a user, with the refresh tokens and access tokens issued
// from them, and notifies the clients through back-channel logout. JWT access tokens stay valid
// until they expire.
func (h *Handler) revokeUserSessions(w http.ResponseWriter, r *http.Request, p Principal) {
	userID, ok := pathUUID(w, r, "user_id", "Invalid user UUID")
	if !ok {
		return
	}
	if _, err := h.deps.Identity.GetUser(r.Context(), p.RealmID, userID); err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return
	}
	if h.deps.Sessions == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Session revocation is not configured")
		return
	}
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to load realm")
		return
	}
	if err := h.deps.Sessions.RevokeAllSessions(r.Context(), rl, userID, auditentity.ActorClient, &p.ClientRefID); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "revoke user sessions failed", "realm_id", p.RealmID, "error", err)
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to revoke sessions")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func pathUUID(w http.ResponseWriter, r *http.Request, name, detail string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", detail)
		return uuid.Nil(), false
	}
	return id, true
}
