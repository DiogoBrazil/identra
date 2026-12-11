package adminhttp

import (
	"net/http"
	"strings"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

func (h *Handler) registerAuditRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/audit-events", h.requireAuth(false, h.handleListGlobalAuditEvents))
	mux.Handle("GET /api/v1/admin/realms/{id}/audit-events", h.requireAuth(false, h.handleListRealmAuditEvents))
}

func (h *Handler) handleListGlobalAuditEvents(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if h.auditSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Audit service not configured")
		return
	}
	if err := h.adminSvc.AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "audit_events", "", "list_global_audit_events")
		httpapi.WriteProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}

	filter, ok := parseAuditFilter(w, r, nil)
	if !ok {
		return
	}

	items, err := h.auditSvc.List(r.Context(), filter)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list audit events")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleListRealmAuditEvents(w http.ResponseWriter, r *http.Request, actor adminentity.SessionActor) {
	if h.auditSvc == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Audit service not configured")
		return
	}
	realmID, ok := h.authorizedRealmID(w, r, actor, "list_realm_audit_events")
	if !ok {
		return
	}

	filter, ok := parseAuditFilter(w, r, &realmID)
	if !ok {
		return
	}

	items, err := h.auditSvc.List(r.Context(), filter)
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list realm audit events")
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseAuditFilter(w http.ResponseWriter, r *http.Request, realmID *uuid.UUID) (auditentity.ListFilter, bool) {
	q := r.URL.Query()
	eventType := strings.TrimSpace(q.Get("event_type"))
	outcomeRaw := strings.TrimSpace(q.Get("outcome"))

	var outcome auditentity.Outcome
	if outcomeRaw != "" {
		switch auditentity.Outcome(outcomeRaw) {
		case auditentity.OutcomeSuccess, auditentity.OutcomeFailure, auditentity.OutcomeDenied:
			outcome = auditentity.Outcome(outcomeRaw)
		default:
			httpapi.WriteProblem(w, r, http.StatusBadRequest, "validation_error", "outcome must be success, failure, or denied")
			return auditentity.ListFilter{}, false
		}
	}

	return auditentity.ListFilter{
		RealmID:   realmID,
		EventType: eventType,
		Outcome:   outcome,
		Limit:     httpapi.IntQuery(r, "limit", 25),
		Offset:    httpapi.IntQuery(r, "offset", 0),
	}, true
}
