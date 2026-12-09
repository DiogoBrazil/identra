// Package outbound defines the secondary (driven) port interfaces required by
// Identra's application layer. Concrete adapters (PostgreSQL, crypto, SMTP, HTTP,
// in-memory rate limiting) implement these contracts without leaking technology details.
package outbound

import (
	"context"

	"github.com/google/uuid"
)

// TxManager abstracts atomic transactional boundaries and multi-realm isolation scopes
// without exposing database drivers or transaction types to the application layer.
type TxManager interface {
	// WithinRealm runs fn inside a transaction strictly isolated to realmID.
	WithinRealm(ctx context.Context, realmID uuid.UUID, fn func(ctx context.Context) error) error
	// WithinGlobalAudit runs fn inside a transaction authorized for instance-level audit operations.
	WithinGlobalAudit(ctx context.Context, fn func(ctx context.Context) error) error
	// WithinGlobalNotify runs fn inside a transaction authorized for instance-level notification outbox operations.
	WithinGlobalNotify(ctx context.Context, fn func(ctx context.Context) error) error
	// WithinTx runs fn inside a standard transaction for global non-RLS tables.
	WithinTx(ctx context.Context, fn func(ctx context.Context) error) error
}
