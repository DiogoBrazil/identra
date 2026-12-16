// Package audit implements application use cases for recording and querying sanitized audit events.
package audit

import (
	"context"
	"errors"
	"time"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

var _ inbound.AuditUseCase = (*Service)(nil)

// Service records sanitized audit events with correlation IDs and queries audit history.
type Service struct {
	repo outbound.AuditRepository
}

// NewService creates an audit Service.
func NewService(repo outbound.AuditRepository) *Service {
	return &Service{repo: repo}
}

// Prepare validates, enriches with correlation ID, redacts metadata, and timestamps an audit event.
func (s *Service) Prepare(ctx context.Context, event auditentity.Event) (auditentity.Event, error) {
	return PrepareEvent(ctx, event)
}

// Record sanitizes metadata, attaches context correlation ID, and persists event.
func (s *Service) Record(ctx context.Context, event auditentity.Event) error {
	if s == nil || s.repo == nil {
		return nil
	}
	prepared, err := PrepareEvent(ctx, event)
	if err != nil {
		return err
	}
	return s.repo.Record(ctx, prepared)
}

// List returns audit events matching filter with clamped pagination bounds.
func (s *Service) List(ctx context.Context, filter auditentity.ListFilter) ([]auditentity.Event, error) {
	if s == nil || s.repo == nil {
		return []auditentity.Event{}, nil
	}
	if filter.Limit <= 0 {
		filter.Limit = 25
	} else if filter.Limit > 100 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	return s.repo.List(ctx, filter)
}

// PrepareEvent validates required fields, attaches correlation ID, redacts sensitive metadata, and sets UTC timestamp.
func PrepareEvent(ctx context.Context, event auditentity.Event) (auditentity.Event, error) {
	if event.EventType == "" || event.ActorType == "" || event.ResourceType == "" {
		return auditentity.Event{}, errors.New("audit event_type, actor_type, and resource_type are required")
	}
	if event.Outcome == "" {
		event.Outcome = auditentity.OutcomeSuccess
	}
	if event.CorrelationID == "" {
		event.CorrelationID = correlation.CorrelationID(ctx)
		if event.CorrelationID == "" {
			event.CorrelationID = correlation.RequestID(ctx)
		}
	}
	// Attach the source IP (when the request middleware set it) so authentication failures,
	// access denials and token-reuse events can be correlated for brute-force/incident response.
	if _, present := event.Metadata["client_ip"]; !present {
		if ip := correlation.ClientIP(ctx); ip != "" {
			if event.Metadata == nil {
				event.Metadata = map[string]any{}
			}
			event.Metadata["client_ip"] = ip
		}
	}
	if event.Metadata != nil {
		event.Metadata = correlation.RedactMap(event.Metadata)
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	return event, nil
}
