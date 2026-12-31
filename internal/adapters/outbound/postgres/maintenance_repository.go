package postgres

import (
	"context"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.MaintenanceRepository = (*MaintenanceRepository)(nil)

// MaintenanceRepository deletes dead rows in small batches, each in its own short transaction, so
// the cleanup never holds locks long enough to slow sign-ins down.
type MaintenanceRepository struct {
	pool *pgxpool.Pool
}

// NewMaintenanceRepository creates the retention repository.
func NewMaintenanceRepository(pool *pgxpool.Pool) *MaintenanceRepository {
	return &MaintenanceRepository{pool: pool}
}

// purgeStep deletes rows of table (aliased x) matching where; $1 is the realm or unused, $2 the
// cutoff and $3 the batch size.
type purgeStep struct {
	table  string
	where  string
	cutoff func(outbound.RetentionCutoffs) time.Time
}

// realmSteps run in order: grants first, then sessions (whose delete cascades to their families,
// client sessions and bound tokens), then families left with no token at all.
var realmSteps = []purgeStep{
	{"auth_requests", "x.expires_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.AuthRequests }},
	{"issued_access_tokens", "x.expires_at < $2 OR x.revoked_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.AccessTokens }},
	// Rotated tokens stay until they expire: presenting one again is how reuse is detected.
	{"refresh_tokens", "x.expires_at < $2 OR x.revoked_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.RefreshTokens }},
	{"user_sessions", "x.expires_at < $2 OR x.idle_expires_at < $2 OR x.revoked_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.UserSessions }},
	// A family is kept while any token references it: deleting it would cascade to live tokens.
	{"refresh_token_families", `NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.realm_id = x.realm_id AND r.family_id = x.id)
		AND NOT EXISTS (SELECT 1 FROM issued_access_tokens a WHERE a.realm_id = x.realm_id AND a.refresh_family_id = x.id)
		AND $2::timestamptz IS NOT NULL`, func(c outbound.RetentionCutoffs) time.Time { return c.RefreshTokens }},
	{"action_tokens", "x.expires_at < $2 OR x.consumed_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.ActionTokens }},
	{"email_change_requests", "x.expires_at < $2 OR (x.status <> 'pending' AND x.updated_at < $2)", func(c outbound.RetentionCutoffs) time.Time { return c.ActionTokens }},
	{"replay_nonces", "x.expires_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.ReplayNonces }},
	{"dpop_nonces", "x.expires_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.DPoPNonces }},
	{"idempotent_operations", "x.expires_at < $2", func(c outbound.RetentionCutoffs) time.Time { return c.IdempotentOperations }},
}

func (r *MaintenanceRepository) RealmIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := r.pool.Query(ctx, `SELECT id FROM realms`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

func (r *MaintenanceRepository) PurgeRealm(ctx context.Context, realmID uuid.UUID, cutoffs outbound.RetentionCutoffs, batchSize int) (int64, error) {
	var total int64
	for _, step := range realmSteps {
		sql := fmt.Sprintf(`DELETE FROM %[1]s WHERE ctid = ANY(ARRAY(
			SELECT x.ctid FROM %[1]s AS x WHERE x.realm_id = $1 AND (%[2]s) LIMIT $3))`, step.table, step.where)
		n, err := r.purgeBatches(ctx, batchSize, func(fn func(pgx.Tx) error) error {
			return database.WithinRealmTx(ctx, r.pool, realmID, fn)
		}, sql, realmID, step.cutoff(cutoffs), batchSize)
		total += n
		if err != nil {
			return total, fmt.Errorf("purge %s: %w", step.table, err)
		}
	}
	return total, nil
}

func (r *MaintenanceRepository) PurgeGlobal(ctx context.Context, cutoffs outbound.RetentionCutoffs, batchSize int) (int64, error) {
	sessions, err := r.purgeBatches(ctx, batchSize, func(fn func(pgx.Tx) error) error {
		return database.WithinGlobalAuditTx(ctx, r.pool, fn)
	}, `DELETE FROM admin_sessions WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM admin_sessions
		WHERE expires_at < $1 OR idle_expires_at < $1 OR revoked_at < $1 LIMIT $2))`, cutoffs.AdminSessions, batchSize)
	if err != nil {
		return sessions, fmt.Errorf("purge admin_sessions: %w", err)
	}
	// The delivery worker's scope sees every realm's jobs; pending ones are never touched.
	jobs, err := r.purgeBatches(ctx, batchSize, func(fn func(pgx.Tx) error) error {
		return database.WithinGlobalNotifyTx(ctx, r.pool, fn)
	}, `DELETE FROM notification_outbox WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM notification_outbox
		WHERE status IN ('sent', 'failed') AND COALESCE(sent_at, created_at) < $1 LIMIT $2))`, cutoffs.Notifications, batchSize)
	if err != nil {
		return sessions + jobs, fmt.Errorf("purge notification_outbox: %w", err)
	}
	buckets, err := r.purgeBatches(ctx, batchSize, func(fn func(pgx.Tx) error) error {
		return database.WithinTx(ctx, r.pool, fn)
	}, `DELETE FROM rate_limit_buckets WHERE ctid = ANY(ARRAY(
		SELECT ctid FROM rate_limit_buckets
		WHERE expires_at < $1 LIMIT $2))`, cutoffs.RateLimitBuckets, batchSize)
	if err != nil {
		return sessions + jobs + buckets, fmt.Errorf("purge rate_limit_buckets: %w", err)
	}
	return sessions + jobs + buckets, nil
}

// purgeBatches repeats one batched DELETE, each in a fresh transaction from within, until a batch
// comes back short.
func (r *MaintenanceRepository) purgeBatches(ctx context.Context, batchSize int, within func(func(pgx.Tx) error) error, sql string, args ...any) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var n int64
		err := within(func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, args...)
			n = tag.RowsAffected()
			return err
		})
		total += n
		if err != nil || n < int64(batchSize) {
			return total, err
		}
	}
}
