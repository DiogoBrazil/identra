package adminhttp

import (
	"errors"
	"net/http"
	"time"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

func (h *Handler) registerKeyRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/realms/{id}/keys", h.requireAuth(false, h.handleListRealmKeys))
	mux.Handle("POST /api/v1/admin/realms/{id}/keys/rotate", h.requireAuth(true, h.handleRotateRealmKey))
}

func (h *Handler) handleListRealmKeys(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if h.keySvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Key store not configured")
		return
	}
	realmID, ok := h.authorizedRealmID(w, r, actor, "list_keys")
	if !ok {
		return
	}
	keys, err := h.keySvc.ListRealmKeys(r.Context(), realmID)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list realm keys")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": keys})
}

type rotateRealmKeyRequest struct {
	Mode               keyentity.RotationMode `json:"mode"`
	GracePeriodSeconds int                    `json:"grace_period_seconds"`
}

func (h *Handler) handleRotateRealmKey(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if h.keySvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Key store not configured")
		return
	}
	realmID, ok := h.authorizedRealmID(w, r, actor, "rotate_key")
	if !ok {
		return
	}

	var req rotateRealmKeyRequest
	if err := httpapi.DecodeStrictJSON(r, &req); err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Mode == "" {
		req.Mode = keyentity.RotationPeriodic
	}
	created, err := h.keySvc.RotateRealmKey(r.Context(), realmID, &actor.AdminID, req.Mode, time.Duration(req.GracePeriodSeconds)*time.Second)
	if errors.Is(err, keyentity.ErrInvalidRotation) {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "validation_error", err.Error())
		return
	}
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to rotate signing key")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, created)
}
