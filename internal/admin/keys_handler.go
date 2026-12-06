package admin

import (
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
)

// SetKeyStore attaches the realm signing key store and envelope cipher for key management endpoints.
func (h *Handler) SetKeyStore(repo crypto.KeyStoreRepository, cipher *crypto.EnvelopeCipher) {
	h.keyRepo = repo
	h.cipher = cipher
}

func (h *Handler) registerKeyRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/realms/{id}/keys", h.requireAuth(false, h.handleListRealmKeys))
	mux.Handle("POST /api/v1/admin/realms/{id}/keys/rotate", h.requireAuth(true, h.handleRotateRealmKey))
}

func (h *Handler) handleListRealmKeys(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if h.keyRepo == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Key store not configured")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "list_keys")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}
	keys, err := h.keyRepo.ListRealmKeys(r.Context(), realmID)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list realm keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

type rotateRealmKeyRequest struct {
	Mode               crypto.RotationMode `json:"mode"`
	GracePeriodSeconds int                 `json:"grace_period_seconds"`
}

func (h *Handler) handleRotateRealmKey(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if h.keyRepo == nil || h.cipher == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Key store not configured")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := AuthorizeRealm(actor, realmID); err != nil {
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
		req.Mode = crypto.RotationPeriodic
	}
	if req.Mode != crypto.RotationPeriodic && req.Mode != crypto.RotationEmergency {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", "mode must be periodic or emergency")
		return
	}
	if req.GracePeriodSeconds < 0 || req.GracePeriodSeconds > 7*86400 {
		writeProblem(w, r, http.StatusBadRequest, "validation_error", "grace_period_seconds must be 0..604800")
		return
	}

	gen, err := crypto.GenerateES256Key(h.cipher, realmID.String())
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to generate signing key")
		return
	}

	ev := audit.Event{
		EventType:    "crypto.realm_key.rotated",
		ActorType:    "administrator",
		ActorID:      &actor.AdminID,
		ResourceType: "signing_key",
		Outcome:      audit.OutcomeSuccess,
		Metadata:     map[string]any{"mode": string(req.Mode), "kid": gen.KID},
	}
	created, err := h.keyRepo.RotateRealmKey(r.Context(), realmID, *gen, req.Mode, time.Duration(req.GracePeriodSeconds)*time.Second, ev)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to rotate signing key")
		return
	}
	writeJSON(w, http.StatusOK, created)
}
