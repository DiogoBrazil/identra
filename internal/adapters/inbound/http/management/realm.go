package management

import (
	"net/http"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// A service account sees and configures only its own realm, like a realm administrator: it cannot
// change the realm status, nor create or delete realms.

func (h *Handler) registerRealmRoutes() {
	h.mux.Handle("GET /api/v1/realm", h.requirePermission(cliententity.PermissionRealmRead, h.getRealm))
	h.mux.Handle("PATCH /api/v1/realm", h.requirePermission(cliententity.PermissionRealmWrite, h.updateRealm))
}

func (h *Handler) getRealm(w http.ResponseWriter, r *http.Request, p Principal) {
	rl, err := h.deps.Realms.GetByID(r.Context(), p.RealmID)
	if err != nil {
		httpapi.WriteRealmUpdateError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(rl.Version))
	httpapi.WriteJSON(w, http.StatusOK, decorateRealm(r, rl))
}

type updateRealmRequest struct {
	Version     *int                  `json:"version"`
	DisplayName *string               `json:"display_name"`
	Subtitle    *string               `json:"subtitle"`
	Settings    *realmentity.Settings `json:"settings"`
	Theme       *realmentity.Theme    `json:"theme"`
}

func (h *Handler) updateRealm(w http.ResponseWriter, r *http.Request, p Principal) {
	var req updateRealmRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	expectedVersion, ok := httpapi.ExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		httpapi.WriteProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required")
		return
	}
	updated, err := h.deps.Realms.Update(r.Context(), auditentity.ActorClient, &p.ClientRefID, outbound.RealmUpdateParams{
		ID:              p.RealmID,
		ExpectedVersion: expectedVersion,
		DisplayName:     req.DisplayName,
		Subtitle:        req.Subtitle,
		Settings:        req.Settings,
		Theme:           req.Theme,
	})
	if err != nil {
		httpapi.WriteRealmUpdateError(w, r, err)
		return
	}
	w.Header().Set("ETag", httpapi.VersionETag(updated.Version))
	httpapi.WriteJSON(w, http.StatusOK, decorateRealm(r, updated))
}

func decorateRealm(r *http.Request, rl realmentity.Realm) realmentity.Realm {
	if rl.Logo == nil {
		return rl
	}
	rc, ok := oidcentity.RealmFromContext(r.Context())
	if !ok || rc.Issuer == "" {
		return rl
	}
	logo := *rl.Logo
	logo.URL = realmentity.LogoPublicURL(rc.Issuer, logo.SHA256)
	rl.Logo = &logo
	return rl
}
