package adminhttp

import (
	"net/http"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type standardClaimInfo struct {
	Name           string   `json:"name"`
	Scope          string   `json:"scope"`
	AttributeTypes []string `json:"attribute_types"`
}

type serverInfoResponse struct {
	inbound.ServerInfo
	StandardClaims []standardClaimInfo `json:"standard_claims"`
}

func (h *Handler) registerSessionRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/server-info", h.requireAuth(false, h.handleServerInfo))
	mux.Handle("GET /api/v1/admin/realms/{id}/users/{user_id}/sessions", h.requireAuth(false, h.handleListUserSessions))
	mux.Handle("POST /api/v1/admin/realms/{id}/users/{user_id}/sessions/revoke", h.requireAuth(true, h.handleRevokeUserSessions))
}

func (h *Handler) handleServerInfo(w http.ResponseWriter, _ *http.Request, _ adminentity.SessionActor) {
	resp := serverInfoResponse{ServerInfo: h.serverInfo}
	for _, c := range realmentity.StandardClaims() {
		resp.StandardClaims = append(resp.StandardClaims, standardClaimInfo{Name: c.Name, Scope: c.Scope, AttributeTypes: c.AttributeTypes})
	}
	httpapi.WriteJSON(w, http.StatusOK, resp)
}

type sessionView struct {
	ID            uuid.UUID `json:"id"`
	AuthTime      string    `json:"auth_time"`
	AMR           []string  `json:"amr"`
	ExpiresAt     string    `json:"expires_at"`
	IdleExpiresAt string    `json:"idle_expires_at"`
	CreatedAt     string    `json:"created_at"`
}

func (h *Handler) userSessionTarget(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor, action string) (realmentity.Realm, uuid.UUID, bool) {
	if h.authSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Session service not configured")
		return realmentity.Realm{}, uuid.Nil(), false
	}
	realmID, ok := h.authorizeRealmAccess(w, r, actor, action)
	if !ok {
		return realmentity.Realm{}, uuid.Nil(), false
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return realmentity.Realm{}, uuid.Nil(), false
	}
	rl, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		return realmentity.Realm{}, uuid.Nil(), false
	}
	// The user must exist in this realm: RLS already scopes the lookup to realmID.
	if _, err := h.identitySvc.GetUser(r.Context(), realmID, userID); err != nil {
		httpapi.WriteIdentityError(w, r, err)
		return realmentity.Realm{}, uuid.Nil(), false
	}
	return rl, userID, true
}

func (h *Handler) handleListUserSessions(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	rl, userID, ok := h.userSessionTarget(w, r, actor, "list_user_sessions")
	if !ok {
		return
	}
	sessions, err := h.authSvc.ListUserSessions(r.Context(), rl.ID, userID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list sessions")
		return
	}
	items := make([]sessionView, 0, len(sessions))
	for _, s := range sessions {
		items = append(items, sessionView{
			ID:            s.ID,
			AuthTime:      s.AuthTime.UTC().Format(timeFormat),
			AMR:           s.AMR,
			ExpiresAt:     s.ExpiresAt.UTC().Format(timeFormat),
			IdleExpiresAt: s.IdleExpiresAt.UTC().Format(timeFormat),
			CreatedAt:     s.CreatedAt.UTC().Format(timeFormat),
		})
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// handleRevokeUserSessions ends every SSO session of the user, revokes all their refresh and access
// tokens, and notifies clients through Back-Channel Logout.
func (h *Handler) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	rl, userID, ok := h.userSessionTarget(w, r, actor, "revoke_user_sessions")
	if !ok {
		return
	}
	if err := h.authSvc.RevokeAllSessions(r.Context(), rl, userID, auditentity.ActorAdministrator, &actor.AdminID); err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to revoke sessions")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const timeFormat = "2006-01-02T15:04:05Z07:00"
