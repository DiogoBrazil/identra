package adminhttp

import (
	"net/http"
	"time"

	"github.com/google/uuid"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

func (h *Handler) registerKeyRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/realms/{id}/keys", h.requireAuth(false, h.handleListRealmKeys))
	mux.Handle("POST /api/v1/admin/realms/{id}/keys/rotate", h.requireAuth(true, h.handleRotateRealmKey))
}

func (h *Handler) handleListRealmKeys(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if h.keySvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Key store not configured")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := h.adminSvc.AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "list_keys")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}
	keys, err := h.keySvc.ListRealmKeys(r.Context(), realmID)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list realm keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

type rotateRealmKeyRequest struct {
	Mode               keyentity.RotationMode `json:"mode"`
	GracePeriodSeconds int                    `json:"grace_period_seconds"`
}

func (h *Handler) handleRotateRealmKey(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if h.keySvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Key store not configured")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := h.adminSvc.AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "rotate_key")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}

	var req rotateRealmKeyRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Mode == "" {
		req.Mode = keyentity.RotationPeriodic
	}
	if req.Mode != keyentity.RotationPeriodic && req.Mode != keyentity.RotationEmergency {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", "mode must be periodic or emergency")
		return
	}
	if req.GracePeriodSeconds < 0 || req.GracePeriodSeconds > 7*86400 {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", "grace_period_seconds must be 0..604800")
		return
	}

	created, err := h.keySvc.RotateRealmKey(r.Context(), realmID, &actor.AdminID, req.Mode, time.Duration(req.GracePeriodSeconds)*time.Second)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to rotate signing key")
		return
	}
	writeJSON(w, http.StatusOK, created)
}
