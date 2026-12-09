package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/auth"
	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

// ServerInfo describes instance capabilities the Admin Console needs to render accurate settings.
type ServerInfo struct {
	// PublicBaseURL is the trusted origin of the OIDC issuers and authentication pages.
	PublicBaseURL string `json:"public_base_url"`
	// PasswordResetDelivery reports whether SMTP is configured, a prerequisite for password reset.
	PasswordResetDelivery bool `json:"password_reset_delivery"`
}

type standardClaimInfo struct {
	Name           string   `json:"name"`
	Scope          string   `json:"scope"`
	AttributeTypes []string `json:"attribute_types"`
}

type serverInfoResponse struct {
	ServerInfo
	StandardClaims []standardClaimInfo `json:"standard_claims"`
}

// SetServerInfo publishes instance capabilities through GET /api/v1/admin/server-info.
func (h *Handler) SetServerInfo(info ServerInfo) {
	h.serverInfo = info
}

// SetAuthService enables realm user session administration.
func (h *Handler) SetAuthService(svc *auth.Service) {
	h.authSvc = svc
}

func (h *Handler) registerSessionRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/server-info", h.requireAuth(false, h.handleServerInfo))
	mux.Handle("GET /api/v1/admin/realms/{id}/users/{user_id}/sessions", h.requireAuth(false, h.handleListUserSessions))
	mux.Handle("POST /api/v1/admin/realms/{id}/users/{user_id}/sessions/revoke", h.requireAuth(true, h.handleRevokeUserSessions))
}

func (h *Handler) handleServerInfo(w http.ResponseWriter, _ *http.Request, _ SessionActor) {
	resp := serverInfoResponse{ServerInfo: h.serverInfo}
	for _, c := range realm.StandardClaims() {
		resp.StandardClaims = append(resp.StandardClaims, standardClaimInfo{Name: c.Name, Scope: c.Scope, AttributeTypes: c.AttributeTypes})
	}
	writeJSON(w, http.StatusOK, resp)
}

type sessionView struct {
	ID            uuid.UUID `json:"id"`
	AuthTime      string    `json:"auth_time"`
	AMR           []string  `json:"amr"`
	ExpiresAt     string    `json:"expires_at"`
	IdleExpiresAt string    `json:"idle_expires_at"`
	CreatedAt     string    `json:"created_at"`
}

func (h *Handler) userSessionTarget(w http.ResponseWriter, r *http.Request, actor SessionActor, action string) (realm.Realm, uuid.UUID, bool) {
	if h.authSvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Session service not configured")
		return realm.Realm{}, uuid.Nil, false
	}
	realmID, ok := h.authorizeRealmAccess(w, r, actor, action)
	if !ok {
		return realm.Realm{}, uuid.Nil, false
	}
	userID, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid user UUID")
		return realm.Realm{}, uuid.Nil, false
	}
	rl, err := h.realmSvc.GetByID(r.Context(), realmID)
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
		return realm.Realm{}, uuid.Nil, false
	}
	// The user must exist in this realm: RLS already scopes the lookup to realmID.
	if _, err := h.identitySvc.GetUser(r.Context(), realmID, userID); err != nil {
		h.writeIdentityError(w, r, err)
		return realm.Realm{}, uuid.Nil, false
	}
	return rl, userID, true
}

func (h *Handler) handleListUserSessions(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	rl, userID, ok := h.userSessionTarget(w, r, actor, "list_user_sessions")
	if !ok {
		return
	}
	sessions, err := h.authSvc.ListUserSessions(r.Context(), rl.ID, userID)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list sessions")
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
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// handleRevokeUserSessions ends every SSO session of the user, revokes all their refresh and access
// tokens, and notifies clients through Back-Channel Logout.
func (h *Handler) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	rl, userID, ok := h.userSessionTarget(w, r, actor, "revoke_user_sessions")
	if !ok {
		return
	}
	if err := h.authSvc.RevokeAllSessions(r.Context(), rl, userID, "administrator", &actor.AdminID); err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to revoke sessions")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const timeFormat = "2006-01-02T15:04:05Z07:00"

// validateRealmClaimSettings checks standard claim and recovery mappings against the published schema,
// so an administrator cannot release sensitive attributes or point claims at incompatible types.
func (h *Handler) validateRealmClaimSettings(ctx context.Context, realmID uuid.UUID, s realm.Settings) error {
	needsSchema := len(s.StandardClaims) > 0 || s.RecoveryEmailAttribute != ""
	if !needsSchema || h.identitySvc == nil {
		return nil
	}
	sv, err := h.identitySvc.GetPublishedSchema(ctx, realmID)
	if err != nil {
		if errors.Is(err, identity.ErrSchemaNotFound) {
			return fmt.Errorf("%w: publish the user schema before mapping attributes", realm.ErrInvalidSettings)
		}
		return err
	}
	for claimName, attr := range s.StandardClaims {
		std, ok := realm.LookupStandardClaim(claimName)
		if !ok {
			return fmt.Errorf("%w: unsupported standard claim %q", realm.ErrInvalidSettings, claimName)
		}
		if _, err := sv.Definition.ClaimSource(attr, std.AttributeTypes); err != nil {
			return errors.Join(realm.ErrInvalidSettings, fmt.Errorf("claim %s: %w", claimName, err))
		}
	}
	if s.RecoveryEmailAttribute != "" {
		found := false
		for _, a := range sv.Definition.Attributes {
			if a.Name == s.RecoveryEmailAttribute {
				found = a.Type == identity.TypeEmail
			}
		}
		if !found {
			return fmt.Errorf("%w: recovery_email_attribute must name an e-mail attribute of the published schema", realm.ErrInvalidSettings)
		}
	}
	return nil
}

// validateClientClaimSources requires custom claim mappings to read existing, non-sensitive attributes
// of the published schema. The token pipeline enforces the same rule at issuance time.
func (h *Handler) validateClientClaimSources(ctx context.Context, realmID uuid.UUID, settings *client.Settings) error {
	if settings == nil || len(settings.ClaimMappings) == 0 || h.identitySvc == nil {
		return nil
	}
	sv, err := h.identitySvc.GetPublishedSchema(ctx, realmID)
	if err != nil {
		if errors.Is(err, identity.ErrSchemaNotFound) {
			return fmt.Errorf("%w: publish the user schema before mapping attributes to claims", client.ErrInvalidClientConfig)
		}
		return err
	}
	for _, m := range settings.ClaimMappings {
		if _, err := sv.Definition.ClaimSource(m.SourceAttribute, nil); err != nil {
			return errors.Join(client.ErrInvalidClientConfig, fmt.Errorf("claim %s: %w", m.TargetClaim, err))
		}
	}
	return nil
}

// SchemaReferenceGuard returns an identity publish guard that refuses a schema which removes an
// attribute, makes it sensitive or changes it to an incompatible type while realm claims, password
// recovery or client claim mappings still reference it.
func SchemaReferenceGuard(realmSvc *realm.Service, clientSvc *client.Service) func(context.Context, uuid.UUID, identity.SchemaDefinition) error {
	return func(ctx context.Context, realmID uuid.UUID, next identity.SchemaDefinition) error {
		rl, err := realmSvc.GetByID(ctx, realmID)
		if err != nil {
			return err
		}
		for claimName, attr := range rl.Settings.StandardClaims {
			std, _ := realm.LookupStandardClaim(claimName)
			if _, err := next.ClaimSource(attr, std.AttributeTypes); err != nil {
				return fmt.Errorf("realm claim %s still uses attribute %q: %w", claimName, attr, err)
			}
		}
		if a := rl.Settings.RecoveryEmailAttribute; a != "" {
			ok := false
			for _, d := range next.Attributes {
				ok = ok || (d.Name == a && d.Type == identity.TypeEmail)
			}
			if !ok {
				return fmt.Errorf("e-mail verification and password recovery still use e-mail attribute %q", a)
			}
		}
		const page = 100
		for offset := 0; ; offset += page {
			clients, err := clientSvc.List(ctx, realmID, page, offset)
			if err != nil {
				return err
			}
			for _, c := range clients {
				for _, m := range c.Settings.ClaimMappings {
					if _, err := next.ClaimSource(m.SourceAttribute, nil); err != nil {
						return fmt.Errorf("client %s maps attribute %q to claim %s: %w", c.ClientID, m.SourceAttribute, m.TargetClaim, err)
					}
				}
			}
			if len(clients) < page {
				return nil
			}
		}
	}
}
