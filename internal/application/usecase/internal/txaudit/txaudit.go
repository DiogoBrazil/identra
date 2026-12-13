// Package txaudit runs use-case work inside the optional transaction manager and records audit
// events through the optional audit use case, so services built without either still work.
package txaudit

import (
	"context"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

// InRealm runs fn in a transaction scoped to realmID, or directly when tx is nil.
func InRealm(ctx context.Context, tx outbound.TxManager, realmID uuid.UUID, fn func(context.Context) error) error {
	if tx == nil {
		return fn(ctx)
	}
	return tx.WithinRealm(ctx, realmID, fn)
}

// InGlobalAudit runs fn in a transaction allowed to write instance-level audit events, or directly
// when tx is nil.
func InGlobalAudit(ctx context.Context, tx outbound.TxManager, fn func(context.Context) error) error {
	if tx == nil {
		return fn(ctx)
	}
	return tx.WithinGlobalAudit(ctx, fn)
}

// Record records ev, or does nothing when audit is nil.
func Record(ctx context.Context, audit inbound.AuditUseCase, ev auditentity.Event) error {
	if audit == nil {
		return nil
	}
	return audit.Record(ctx, ev)
}
