package adminhttp

import (
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

func (h *Handler) registerClientRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/admin/realms/{id}/clients", h.requireAuth(true, h.handleCreateClient))
	mux.Handle("GET /api/v1/admin/realms/{id}/clients", h.requireAuth(false, h.handleListClients))
	mux.Handle("GET /api/v1/admin/realms/{id}/clients/{client_id}", h.requireAuth(false, h.handleGetClient))
	mux.Handle("PATCH /api/v1/admin/realms/{id}/clients/{client_id}", h.requireAuth(true, h.handleUpdateClient))
	mux.Handle("POST /api/v1/admin/realms/{id}/clients/{client_id}/secrets/rotate", h.requireAuth(true, h.handleRotateClientSecret))
	mux.Handle("POST /api/v1/admin/realms/{id}/clients/{client_id}/disable", h.requireAuth(true, h.handleDisableClient))
	mux.Handle("DELETE /api/v1/admin/realms/{id}/clients/{client_id}", h.requireAuth(true, h.handleDeleteClient))
}

func (h *Handler) authorizeClientRealm(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor, action string) (uuid.UUID, bool) {
	if h.clientSvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Client service not configured")
		return uuid.Nil, false
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return uuid.Nil, false
	}
	if err := h.adminSvc.AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), action)
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return uuid.Nil, false
	}
	return realmID, true
}

type createClientRequest struct {
	ClientID               string                  `json:"client_id"`
	Name                   string                  `json:"name"`
	Description            string                  `json:"description"`
	ClientType             cliententity.ClientType `json:"client_type"`
	RedirectURIs           []string                `json:"redirect_uris"`
	PostLogoutRedirectURIs []string                `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string                `json:"allowed_origins"`
	Audiences              []string                `json:"audiences"`
	AllowedScopes          []string                `json:"allowed_scopes"`
	DefaultScopes          []string                `json:"default_scopes"`
	BackChannelLogoutURI   string                  `json:"backchannel_logout_uri"`
	Settings               *cliententity.Settings  `json:"settings"`
}

func (h *Handler) handleCreateClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "create_client")
	if !ok {
		return
	}
	var req createClientRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := clientusecase.ValidateClaimSources(r.Context(), h.identitySvc, realmID, req.Settings); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	res, err := h.clientSvc.Create(r.Context(), realmID, "administrator", &actor.AdminID, inbound.CreateClientParams{
		ClientID:               req.ClientID,
		Name:                   req.Name,
		Description:            req.Description,
		ClientType:             req.ClientType,
		RedirectURIs:           req.RedirectURIs,
		PostLogoutRedirectURIs: req.PostLogoutRedirectURIs,
		AllowedOrigins:         req.AllowedOrigins,
		Audiences:              req.Audiences,
		AllowedScopes:          req.AllowedScopes,
		DefaultScopes:          req.DefaultScopes,
		BackChannelLogoutURI:   req.BackChannelLogoutURI,
		Settings:               req.Settings,
	})
	if err != nil {
		h.writeClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(res.Client.Version))
	writeJSON(w, http.StatusCreated, res)
}

func (h *Handler) handleListClients(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "list_clients")
	if !ok {
		return
	}
	limit := parseIntQuery(r, "limit", 25)
	offset := parseIntQuery(r, "offset", 0)
	items, err := h.clientSvc.List(r.Context(), realmID, limit, offset)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list clients")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleGetClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "get_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	c, err := h.clientSvc.GetByID(r.Context(), realmID, cid)
	if err != nil {
		h.writeClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(c.Version))
	writeJSON(w, http.StatusOK, c)
}

type updateClientRequest struct {
	Version                *int                   `json:"version"`
	Name                   *string                `json:"name"`
	Description            *string                `json:"description"`
	Status                 *cliententity.Status   `json:"status"`
	RedirectURIs           []string               `json:"redirect_uris"`
	PostLogoutRedirectURIs []string               `json:"post_logout_redirect_uris"`
	AllowedOrigins         []string               `json:"allowed_origins"`
	Audiences              []string               `json:"audiences"`
	AllowedScopes          []string               `json:"allowed_scopes"`
	DefaultScopes          []string               `json:"default_scopes"`
	BackChannelLogoutURI   *string                `json:"backchannel_logout_uri"`
	Settings               *cliententity.Settings `json:"settings"`
}

func (h *Handler) handleUpdateClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "update_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	var req updateClientRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required")
		return
	}
	if err := clientusecase.ValidateClaimSources(r.Context(), h.identitySvc, realmID, req.Settings); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		return
	}

	updated, err := h.clientSvc.Update(r.Context(), realmID, "administrator", &actor.AdminID, outbound.ClientUpdateParams{
		ID:                     cid,
		ExpectedVersion:        expectedVersion,
		Name:                   req.Name,
		Description:            req.Description,
		Status:                 req.Status,
		RedirectURIs:           req.RedirectURIs,
		PostLogoutRedirectURIs: req.PostLogoutRedirectURIs,
		AllowedOrigins:         req.AllowedOrigins,
		Audiences:              req.Audiences,
		AllowedScopes:          req.AllowedScopes,
		DefaultScopes:          req.DefaultScopes,
		BackChannelLogoutURI:   req.BackChannelLogoutURI,
		Settings:               req.Settings,
	})
	if err != nil {
		h.writeClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(updated.Version))
	writeJSON(w, http.StatusOK, updated)
}

type rotateSecretRequest struct {
	GracePeriodSeconds int `json:"grace_period_seconds"`
}

func (h *Handler) handleRotateClientSecret(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "rotate_client_secret")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	var req rotateSecretRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeStrictJSON(r, &req); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}
	if req.GracePeriodSeconds < 0 || req.GracePeriodSeconds > 7*86400 {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", "grace_period_seconds must be 0..604800")
		return
	}

	secret, err := h.clientSvc.RotateSecret(r.Context(), realmID, "administrator", &actor.AdminID, cid, time.Duration(req.GracePeriodSeconds)*time.Second)
	if err != nil {
		h.writeClientError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}

func (h *Handler) handleDisableClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "disable_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	disabled, err := h.clientSvc.Disable(r.Context(), realmID, "administrator", &actor.AdminID, cid, expectedVersion)
	if err != nil {
		h.writeClientError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, disabled)
}

func (h *Handler) handleDeleteClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "delete_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	if err := h.clientSvc.Delete(r.Context(), realmID, "administrator", &actor.AdminID, cid, expectedVersion); err != nil {
		h.writeClientError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) writeClientError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, cliententity.ErrClientNotFound):
		writeProblem(w, r, http.StatusNotFound, "not_found", "Client not found")
	case errors.Is(err, cliententity.ErrClientConflict):
		writeProblem(w, r, http.StatusPreconditionFailed, "client_conflict", "Client already exists or version conflict")
	case errors.Is(err, cliententity.ErrInvalidClientConfig), errors.Is(err, cliententity.ErrReservedClaim), errors.Is(err, cliententity.ErrInvalidRedirectURI):
		writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	default:
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Client operation failed")
	}
}
