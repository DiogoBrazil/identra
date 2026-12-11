package management

import (
	"errors"
	"net/http"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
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
		writeRealmError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(rl.Version))
	writeJSON(w, http.StatusOK, rl)
}

type updateRealmRequest struct {
	Version     *int                  `json:"version"`
	DisplayName *string               `json:"display_name"`
	Settings    *realmentity.Settings `json:"settings"`
	Theme       *realmentity.Theme    `json:"theme"`
}

func (h *Handler) updateRealm(w http.ResponseWriter, r *http.Request, p Principal) {
	var req updateRealmRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	expectedVersion, ok := extractExpectedVersion(r.Header.Get("If-Match"), req.Version)
	if !ok {
		writeProblem(w, r, http.StatusPreconditionRequired, "version_required", "If-Match header or version field is required")
		return
	}
	if req.Settings != nil {
		if err := req.Settings.Validate(); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
		if err := realmusecase.ValidateClaimSettings(r.Context(), h.deps.Identity, p.RealmID, *req.Settings); err != nil {
			writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
	}
	updated, err := h.deps.Realms.Update(r.Context(), auditentity.ActorClient, &p.ClientRefID, outbound.RealmUpdateParams{
		ID:              p.RealmID,
		ExpectedVersion: expectedVersion,
		DisplayName:     req.DisplayName,
		Settings:        req.Settings,
		Theme:           req.Theme,
	})
	if err != nil {
		writeRealmError(w, r, err)
		return
	}
	w.Header().Set("ETag", formatVersionETag(updated.Version))
	writeJSON(w, http.StatusOK, updated)
}

func writeRealmError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, realmentity.ErrRealmNotFound):
		writeProblem(w, r, http.StatusNotFound, "not_found", "Realm not found")
	case errors.Is(err, realmentity.ErrRealmConflict):
		writeProblem(w, r, http.StatusPreconditionFailed, "version_conflict", "Realm was modified concurrently")
	default:
		writeProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
	}
}
