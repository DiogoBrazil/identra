package database

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/DiogoBrazil/identra/migrations"
)

const migrationAdvisoryLockID int64 = 0x4944454E54524131 // "IDENTRA1"

// DBTX represents a common interface satisfied by *pgxpool.Pool and pgx.Tx.
type DBTX interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type boundTxScope string

const (
	scopeRealm        boundTxScope = "realm"
	scopeGlobalAudit  boundTxScope = "global_audit"
	scopeGlobalNotify boundTxScope = "global_notify"
	scopePlain        boundTxScope = "plain"
)

type boundTxKey struct{}

type boundTx struct {
	pool    *pgxpool.Pool
	scope   boundTxScope
	realmID uuid.UUID
	tx      pgx.Tx
}

// NewPool opens a configured pgxpool.Pool and verifies connectivity.
func NewPool(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	if databaseURL == "" {
		return nil, errors.New("database URL is required")
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

// Reader returns the transaction bound to ctx for pool, whatever its scope, or pool itself when
// none is bound. Use it only for reads of tables outside row-level security (such as realms), so
// that a read made inside a bound transaction reuses that connection instead of taking a second
// one from the pool.
func Reader(ctx context.Context, pool *pgxpool.Pool) DBTX {
	if bound, ok := ctx.Value(boundTxKey{}).(boundTx); ok && bound.pool == pool {
		return bound.tx
	}
	return pool
}

// WithinRealmTx starts a transaction scoped strictly to realmID using PostgreSQL
// transaction-local configuration (`set_config(..., true)`), preventing context leakage across pooled connections.
func WithinRealmTx(ctx context.Context, pool *pgxpool.Pool, realmID uuid.UUID, fn func(tx pgx.Tx) error) error {
	if realmID == uuid.Nil() {
		return errors.New("realmID must not be nil")
	}
	if bound, ok := ctx.Value(boundTxKey{}).(boundTx); ok {
		if bound.pool != pool || bound.scope != scopeRealm || bound.realmID != realmID {
			return errors.New("cannot change connection pool, scope, or realm within a bound transaction")
		}
		return fn(bound.tx)
	}
	return withinTxWithSetting(ctx, pool, "identra.realm_id", realmID.String(), fn)
}

// WithinIndependentRealmTx always starts a new realm-scoped transaction independent of any
// outer bound transaction on ctx, ensuring commits (such as anti-replay inserts) persist even
// when an outer business transaction rolls back.
func WithinIndependentRealmTx(ctx context.Context, pool *pgxpool.Pool, realmID uuid.UUID, fn func(tx pgx.Tx) error) error {
	if realmID == uuid.Nil() {
		return errors.New("realmID must not be nil")
	}
	return withinTxWithSetting(ctx, pool, "identra.realm_id", realmID.String(), fn)
}

// WithRealmTxContext lets an operation and its synchronous repository calls share
// one realm-scoped transaction. Only the outer call commits or rolls back that transaction.
func WithRealmTxContext(ctx context.Context, pool *pgxpool.Pool, realmID uuid.UUID, fn func(context.Context) error) error {
	return WithinRealmTx(ctx, pool, realmID, func(tx pgx.Tx) error {
		return fn(context.WithValue(ctx, boundTxKey{}, boundTx{
			pool:    pool,
			scope:   scopeRealm,
			realmID: realmID,
			tx:      tx,
		}))
	})
}

// WithinGlobalAuditTx starts a transaction with transaction-local `identra.global_audit = 'true'`
// for recording instance-level (non-realm) audit events safely under RLS.
func WithinGlobalAuditTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	if bound, ok := ctx.Value(boundTxKey{}).(boundTx); ok {
		if bound.pool != pool || bound.scope != scopeGlobalAudit {
			return errors.New("cannot change connection pool or scope within a bound transaction")
		}
		return fn(bound.tx)
	}
	return withinTxWithSetting(ctx, pool, "identra.global_audit", "true", fn)
}

// WithGlobalAuditTxContext binds a global-audit RLS transaction to the context.
func WithGlobalAuditTxContext(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context) error) error {
	return WithinGlobalAuditTx(ctx, pool, func(tx pgx.Tx) error {
		return fn(context.WithValue(ctx, boundTxKey{}, boundTx{
			pool:  pool,
			scope: scopeGlobalAudit,
			tx:    tx,
		}))
	})
}

// WithinGlobalNotifyTx starts a transaction with transaction-local `identra.global_notify = 'true'`
// for worker outbox polling and instance-level notifications under RLS.
func WithinGlobalNotifyTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	if bound, ok := ctx.Value(boundTxKey{}).(boundTx); ok {
		if bound.pool != pool || bound.scope != scopeGlobalNotify {
			return errors.New("cannot change connection pool or scope within a bound transaction")
		}
		return fn(bound.tx)
	}
	return withinTxWithSetting(ctx, pool, "identra.global_notify", "true", fn)
}

// WithGlobalNotifyTxContext binds a global-notify RLS transaction to the context.
func WithGlobalNotifyTxContext(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context) error) error {
	return WithinGlobalNotifyTx(ctx, pool, func(tx pgx.Tx) error {
		return fn(context.WithValue(ctx, boundTxKey{}, boundTx{
			pool:  pool,
			scope: scopeGlobalNotify,
			tx:    tx,
		}))
	})
}

// WithinTx starts a standard PostgreSQL transaction for global tables (e.g., realms, administrators).
func WithinTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	if bound, ok := ctx.Value(boundTxKey{}).(boundTx); ok {
		if bound.pool != pool || bound.scope != scopePlain {
			return errors.New("cannot change connection pool or scope within a bound transaction")
		}
		return fn(bound.tx)
	}
	return beginAndCommitTx(ctx, pool, fn)
}

// WithTxContext binds a standard PostgreSQL transaction to the context.
func WithTxContext(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context) error) error {
	return WithinTx(ctx, pool, func(tx pgx.Tx) error {
		return fn(context.WithValue(ctx, boundTxKey{}, boundTx{
			pool:  pool,
			scope: scopePlain,
			tx:    tx,
		}))
	})
}

func beginAndCommitTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if rbErr := tx.Rollback(context.Background()); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			_ = rbErr
		}
	}()

	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

func withinTxWithSetting(ctx context.Context, pool *pgxpool.Pool, key, val string, fn func(tx pgx.Tx) error) error {
	return beginAndCommitTx(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, key, val); err != nil {
			return fmt.Errorf("set transaction setting %s: %w", key, err)
		}
		return fn(tx)
	})
}

// Migrate applies embedded goose SQL migrations using a PostgreSQL advisory lock
// to serialize concurrent migration executions across replicas.
func Migrate(ctx context.Context, databaseURL string) error {
	pool, err := NewPool(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection for migration lock: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("acquire advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationAdvisoryLockID)
	}()

	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		return fmt.Errorf("create goose provider: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}
