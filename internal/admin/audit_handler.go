package admin

import (
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
)

func (h *Handler) registerAuditRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin/audit-events", h.requireAuth(false, h.handleListGlobalAuditEvents))
	mux.Handle("GET /api/v1/admin/realms/{id}/audit-events", h.requireAuth(false, h.handleListRealmAuditEvents))
}

func (h *Handler) handleListGlobalAuditEvents(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if h.auditSvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Audit service not configured")
		return
	}
	if err := AuthorizeGlobal(actor); err != nil {
		h.recordDenied(r, actor, "audit_events", "", "list_global_audit_events")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Global administrator privilege required")
		return
	}

	filter, ok := parseAuditFilter(w, r, nil)
	if !ok {
		return
	}

	items, err := h.auditSvc.List(r.Context(), filter)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) handleListRealmAuditEvents(w http.ResponseWriter, r *http.Request, actor SessionActor) {
	if h.auditSvc == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "service_unavailable", "Audit service not configured")
		return
	}
	realmID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusBadRequest, "invalid_id", "Invalid realm UUID")
		return
	}
	if err := AuthorizeRealm(actor, realmID); err != nil {
		h.recordDenied(r, actor, "realm", realmID.String(), "list_realm_audit_events")
		writeProblem(w, r, http.StatusForbidden, "forbidden", "Insufficient permissions for target realm")
		return
	}

	filter, ok := parseAuditFilter(w, r, &realmID)
	if !ok {
		return
	}

	items, err := h.auditSvc.List(r.Context(), filter)
	if err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "internal_error", "Failed to list realm audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseAuditFilter(w http.ResponseWriter, r *http.Request, realmID *uuid.UUID) (audit.ListFilter, bool) {
	q := r.URL.Query()
	eventType := strings.TrimSpace(q.Get("event_type"))
	outcomeRaw := strings.TrimSpace(q.Get("outcome"))

	var outcome audit.Outcome
	if outcomeRaw != "" {
		switch audit.Outcome(outcomeRaw) {
		case audit.OutcomeSuccess, audit.OutcomeFailure, audit.OutcomeDenied:
			outcome = audit.Outcome(outcomeRaw)
		default:
			writeProblem(w, r, http.StatusBadRequest, "validation_error", "outcome must be success, failure, or denied")
			return audit.ListFilter{}, false
		}
	}

	return audit.ListFilter{
		RealmID:   realmID,
		EventType: eventType,
		Outcome:   outcome,
		Limit:     parseIntQuery(r, "limit", 25),
		Offset:    parseIntQuery(r, "offset", 0),
	}, true
}
