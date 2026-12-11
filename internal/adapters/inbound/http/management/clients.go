package management

import (
	"net/http"
	"time"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

// Service accounts hold management permissions, so the management API never creates, changes,
// reconfigures or takes over one: that stays with administrators in the admin console. A client
// also cannot change, disable, delete or rotate the secret of itself.

func (h *Handler) registerClientRoutes() {
	h.mux.Handle("GET /api/v1/clients", h.requirePermission(cliententity.PermissionClientsRead, h.listClients))
	h.mux.Handle("GET /api/v1/clients/{client_id}", h.requirePermission(cliententity.PermissionClientsRead, h.getClient))
	h.mux.Handle("POST /api/v1/clients", h.requirePermission(cliententity.PermissionClientsWrite, h.createClient))
	h.mux.Handle("PATCH /api/v1/clients/{client_id}", h.requirePermission(cliententity.PermissionClientsWrite, h.updateClient))
	h.mux.Handle("POST /api/v1/clients/{client_id}/disable", h.requirePermission(cliententity.PermissionClientsWrite, h.disableClient))
	h.mux.Handle("POST /api/v1/clients/{client_id}/secrets/rotate", h.requirePermission(cliententity.PermissionClientsWrite, h.rotateClientSecret))
	h.mux.Handle("DELETE /api/v1/clients/{client_id}", h.requirePermission(cliententity.PermissionClientsWrite, h.deleteClient))
}

func (h *Handler) listClients(w http.ResponseWriter, r *http.Request, p Principal) {
	items, err := h.deps.Clients.List(r.Context(), p.RealmID, httpapi.IntQuery(r, "limit", 25), httpapi.IntQuery(r, "offset", 0))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list clients")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) getClient(w http.ResponseWriter, r *http.Request, p Principal) {
	id, ok := pathUUID(w, r, "client_id", "Invalid client UUID")
	if !ok {
		return
	}
	c, err := h.deps.Clients.GetByID(r.Context(), p.RealmID, id)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(c.Version))
	httpapi.WriteJSON(w, http.StatusOK, c)
}

func (h *Handler) createClient(w http.ResponseWriter, r *http.Request, p Principal) {
	var req httpapi.CreateClientRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Settings != nil && req.Settings.ServiceAccount != nil {
		h.recordDenied(r, p, "create_service_account")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Service accounts can only be configured in the admin console")
		return
	}
	res, err := h.deps.Clients.Create(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, inbound.CreateClientParams{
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

func (h *Handler) updateClient(w http.ResponseWriter, r *http.Request, p Principal) {
	target, ok := h.modifiableClient(w, r, p, "update_client")
	if !ok {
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
	if req.Settings != nil {
		// modifiableClient already refused clients with a service account, and none can be added here.
		if req.Settings.ServiceAccount != nil {
			h.recordDenied(r, p, "update_service_account")
			httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Service accounts can only be configured in the admin console")
			return
		}
	}
	updated, err := h.deps.Clients.Update(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, outbound.ClientUpdateParams{
		ID:                     target.ID,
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

func (h *Handler) disableClient(w http.ResponseWriter, r *http.Request, p Principal) {
	target, ok := h.modifiableClient(w, r, p, "disable_client")
	if !ok {
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	disabled, err := h.deps.Clients.Disable(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, target.ID, expectedVersion)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, disabled)
}

type rotateSecretRequest struct {
	GracePeriodSeconds int `json:"grace_period_seconds"`
}

func (h *Handler) rotateClientSecret(w http.ResponseWriter, r *http.Request, p Principal) {
	target, ok := h.modifiableClient(w, r, p, "rotate_client_secret")
	if !ok {
		return
	}
	var req rotateSecretRequest
	if r.ContentLength != 0 {
		if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
			httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}
	secret, err := h.deps.Clients.RotateSecret(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, target.ID, time.Duration(req.GracePeriodSeconds)*time.Second)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"client_secret": secret})
}

func (h *Handler) deleteClient(w http.ResponseWriter, r *http.Request, p Principal) {
	target, ok := h.modifiableClient(w, r, p, "delete_client")
	if !ok {
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), nil)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header is required")
		return
	}
	if err := h.deps.Clients.Delete(r.Context(), p.RealmID, auditentity.ActorClient, &p.ClientRefID, target.ID, expectedVersion); err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// modifiableClient loads the client named in the path and refuses it when it is the caller itself
// or a service account: changing one, or taking over its secret, would let the caller gain
// permissions an administrator did not give it.
func (h *Handler) modifiableClient(w http.ResponseWriter, r *http.Request, p Principal, action string) (cliententity.Client, bool) {
	id, ok := pathUUID(w, r, "client_id", "Invalid client UUID")
	if !ok {
		return cliententity.Client{}, false
	}
	target, err := h.deps.Clients.GetByID(r.Context(), p.RealmID, id)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return cliententity.Client{}, false
	}
	switch {
	case target.ID == p.ClientRefID:
		h.recordDenied(r, p, action+"_self")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "A client cannot change itself through the management API")
		return cliententity.Client{}, false
	case target.Settings.ServiceAccount != nil:
		h.recordDenied(r, p, action+"_service_account")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Service account clients can only be changed in the admin console")
		return cliententity.Client{}, false
	}
	return target, true
}
