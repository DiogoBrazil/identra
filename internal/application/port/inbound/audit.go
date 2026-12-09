// Package inbound defines the primary (driving) port interfaces exposed by
// Identra's application layer to HTTP handlers, OIDC endpoints, workers, and CLI commands.
package inbound

import (
	"context"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

// AuditUseCase defines application operations for recording and querying sanitized audit events.
type AuditUseCase interface {
	Record(ctx context.Context, event auditentity.Event) error
	Prepare(ctx context.Context, event auditentity.Event) (auditentity.Event, error)
	List(ctx context.Context, filter auditentity.ListFilter) ([]auditentity.Event, error)
}
