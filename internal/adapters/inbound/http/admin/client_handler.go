package adminhttp

import (
	"net/http"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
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
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Client service not configured")
		return uuid.Nil(), false
	}
	return h.authorizedRealmID(w, r, actor, action)
}

func (h *Handler) handleCreateClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "create_client")
	if !ok {
		return
	}
	var req httpapi.CreateClientRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	res, err := h.clientSvc.Create(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, inbound.CreateClientParams{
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
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(res.Client.Version))
	httpapi.WriteJSON(w, http.StatusCreated, res)
}

func (h *Handler) handleListClients(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "list_clients")
	if !ok {
		return
	}
	limit := httpapi.IntQuery(r, "limit", 25)
	offset := httpapi.IntQuery(r, "offset", 0)
	items, err := h.clientSvc.List(r.Context(), realmID, limit, offset)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list clients")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleGetClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "get_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	c, err := h.clientSvc.GetByID(r.Context(), realmID, cid)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(c.Version))
	httpapi.WriteJSON(w, http.StatusOK, c)
}

func (h *Handler) handleUpdateClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "update_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	var req httpapi.UpdateClientRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required")
		return
	}

	updated, err := h.clientSvc.Update(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, outbound.ClientUpdateParams{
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
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, updated)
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
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	var req rotateSecretRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
			httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}

	secret, err := h.clientSvc.RotateSecret(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, cid, time.Duration(req.GracePeriodSeconds)*time.Second)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}

func (h *Handler) handleDisableClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "disable_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	disabled, err := h.clientSvc.Disable(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, cid, expectedVersion)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, disabled)
}

func (h *Handler) handleDeleteClient(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "delete_client")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	if err := h.clientSvc.Delete(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, cid, expectedVersion); err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
