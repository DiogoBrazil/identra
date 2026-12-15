package adminhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

func (h *Handler) registerClientRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/admin/realms/{id}/clients", h.requireAuth(true, h.handleCreateClient))
	mux.Handle("GET /api/v1/admin/realms/{id}/credential-authority", h.requireAuth(false, h.handleCredentialAuthority))
	mux.Handle("GET /api/v1/admin/realms/{id}/credential-delegates", h.requireAuth(false, h.handleCredentialDelegates))
	mux.Handle("PUT /api/v1/admin/realms/{id}/credential-delegates/{administrator_id}", h.requireAuth(true, h.handleCredentialDelegation))
	mux.Handle("GET /api/v1/admin/realms/{id}/clients", h.requireAuth(false, h.handleListClients))
	mux.Handle("GET /api/v1/admin/realms/{id}/clients/{client_id}", h.requireAuth(false, h.handleGetClient))
	mux.Handle("PATCH /api/v1/admin/realms/{id}/clients/{client_id}", h.requireAuth(true, h.handleUpdateClient))
	mux.Handle("POST /api/v1/admin/realms/{id}/clients/{client_id}/disable", h.requireAuth(true, h.handleDisableClient))
	mux.Handle("DELETE /api/v1/admin/realms/{id}/clients/{client_id}", h.requireAuth(true, h.handleDeleteClient))
	mux.Handle("GET /api/v1/admin/realms/{id}/clients/{client_id}/keys", h.requireAuth(false, h.handleListClientKeys))
	mux.Handle("POST /api/v1/admin/realms/{id}/clients/{client_id}/keys", h.requireAuth(true, h.handleRegisterClientKey))
	mux.Handle("POST /api/v1/admin/realms/{id}/clients/{client_id}/keys/{key_id}/revoke", h.requireAuth(true, h.handleRevokeClientKey))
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
	limit, ok := httpapi.PageLimit(w, r)
	if !ok {
		return
	}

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

type registerClientKeyRequest struct {
	Purpose     cliententity.KeyPurpose `json:"purpose"`
	KID         string                  `json:"kid"`
	PublicJWK   json.RawMessage         `json:"public_jwk"`
	Description string                  `json:"description"`
	NotBefore   *time.Time              `json:"not_before"`
	ExpiresAt   *time.Time              `json:"expires_at"`
}

func (h *Handler) handleListClientKeys(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "list_client_keys")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	items, err := h.clientSvc.ListPublicKeys(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, cid)
	if err != nil {
		if errors.Is(err, cliententity.ErrCredentialAuthority) {
			h.recordDenied(r, actor, "client", cid.String(), "list_client_keys")
		}
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleRegisterClientKey(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "register_client_key")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	var req registerClientKeyRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	created, err := h.clientSvc.RegisterPublicKey(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, inbound.RegisterClientKeyParams{
		ClientRefID: cid,
		Purpose:     req.Purpose,
		KID:         req.KID,
		PublicJWK:   req.PublicJWK,
		Description: req.Description,
		NotBefore:   req.NotBefore,
		ExpiresAt:   req.ExpiresAt,
	})
	if err != nil {
		if errors.Is(err, cliententity.ErrCredentialAuthority) {
			h.recordDenied(r, actor, "realm", realmID.String(), "register_client_key")
		}
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleRevokeClientKey(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "revoke_client_key")
	if !ok {
		return
	}
	cid, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid client UUID")
		return
	}
	kid, err := uuid.Parse(r.PathValue("key_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid key UUID")
		return
	}
	revoked, err := h.clientSvc.RevokePublicKey(r.Context(), realmID, auditentity.ActorAdministrator, &actor.AdminID, cid, kid)
	if err != nil {
		if errors.Is(err, cliententity.ErrCredentialAuthority) {
			h.recordDenied(r, actor, "realm", realmID.String(), "revoke_client_key")
		}
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, revoked)
}

func (h *Handler) handleCredentialAuthority(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "view_credential_authority")
	if !ok {
		return
	}
	allowed, err := h.clientSvc.CanManageCredentials(r.Context(), realmID, actor.AdminID)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]bool{"allowed": allowed})
}
func (h *Handler) handleCredentialDelegates(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "list_credential_delegates")
	if !ok {
		return
	}
	delegates, err := h.clientSvc.ListCredentialDelegates(r.Context(), realmID, actor.AdminID)
	if err != nil {
		httpapi.WriteClientError(w, r, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": delegates})
}
func (h *Handler) handleCredentialDelegation(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	realmID, ok := h.authorizeClientRealm(w, r, actor, "change_credential_delegation")
	if !ok {
		return
	}
	targetID, err := uuid.Parse(r.PathValue("administrator_id"))
	var body struct {
		Granted *bool `json:"granted"`
	}
	if err != nil || httpapi.DecodeStrictJSON(r, &body) != nil || body.Granted == nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Administrator UUID and granted boolean required")
		return
	}
	if err := h.clientSvc.SetCredentialDelegation(r.Context(), realmID, actor.AdminID, targetID, *body.Granted); err != nil {
		if errors.Is(err, cliententity.ErrCredentialAuthority) {
			h.recordDenied(r, actor, "realm", realmID.String(), "change_credential_delegation")
		}
		httpapi.WriteClientError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
