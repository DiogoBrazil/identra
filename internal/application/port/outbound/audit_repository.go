package outbound

import (
	"context"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

// AuditRepository persists and queries append-only audit events.
// Implementations must participate in any active transaction carried by ctx.
type AuditRepository interface {
	Record(ctx context.Context, event auditentity.Event) error
	List(ctx context.Context, filter auditentity.ListFilter) ([]auditentity.Event, error)
}
