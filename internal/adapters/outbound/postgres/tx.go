// Package postgres implements all PostgreSQL 19 outbound persistence adapters
// with Row-Level Security (RLS) transaction scoping.
package postgres

import (
	"context"
	"errors"
	"uuid"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.TxManager = (*TxManager)(nil)

// TxManager implements outbound.TxManager over a pgxpool.Pool using context-bound
// PostgreSQL transactions with transaction-local RLS settings.
type TxManager struct {
	pool *pgxpool.Pool
}

// NewTxManager creates a PostgreSQL-backed TxManager.
func NewTxManager(pool *pgxpool.Pool) *TxManager {
	return &TxManager{pool: pool}
}

func (m *TxManager) WithinRealm(ctx context.Context, realmID uuid.UUID, fn func(ctx context.Context) error) error {
	return database.WithRealmTxContext(ctx, m.pool, realmID, fn)
}

func (m *TxManager) WithinGlobalAudit(ctx context.Context, fn func(ctx context.Context) error) error {
	return database.WithGlobalAuditTxContext(ctx, m.pool, fn)
}

func (m *TxManager) WithinGlobalNotify(ctx context.Context, fn func(ctx context.Context) error) error {
	return database.WithGlobalNotifyTxContext(ctx, m.pool, fn)
}

func (m *TxManager) WithinTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return database.WithTxContext(ctx, m.pool, fn)
}

// isUniqueViolation reports whether err is a PostgreSQL unique_violation (SQLSTATE 23505).
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
