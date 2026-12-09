package postgres

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	notifyentity "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

const outboxClaimLease = 2 * time.Minute

var _ outbound.OutboxRepository = (*OutboxRepository)(nil)

// OutboxRepository implements outbound.OutboxRepository over PostgreSQL 19 with SKIP LOCKED.
type OutboxRepository struct {
	pool *pgxpool.Pool
}

// NewOutboxRepository creates a PostgreSQL outbox repository.
func NewOutboxRepository(pool *pgxpool.Pool) *OutboxRepository {
	return &OutboxRepository{pool: pool}
}

func (r *OutboxRepository) Enqueue(ctx context.Context, item notifyentity.OutboxItem) error {
	insert := func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO notification_outbox (id, realm_id, channel, recipient_enc, template, payload_enc, status, next_attempt_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7)
		`, item.ID, item.RealmID, item.Channel, item.RecipientEnc, item.Template, item.PayloadEnc, item.NextAttemptAt)
		return err
	}
	if item.RealmID != nil {
		return database.WithinRealmTx(ctx, r.pool, *item.RealmID, insert)
	}
	return database.WithinGlobalNotifyTx(ctx, r.pool, insert)
}

func (r *OutboxRepository) ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]notifyentity.OutboxItem, error) {
	var items []notifyentity.OutboxItem
	err := database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			UPDATE notification_outbox o SET next_attempt_at = $3
			FROM (
				SELECT id FROM notification_outbox
				WHERE status = 'pending' AND next_attempt_at <= $1
				ORDER BY next_attempt_at ASC
				LIMIT $2
				FOR UPDATE SKIP LOCKED
			) due
			WHERE o.id = due.id
			RETURNING o.id, o.realm_id, o.channel, o.recipient_enc, o.template, o.payload_enc, o.status, o.attempts, o.next_attempt_at, o.last_error
		`, now, limit, now.Add(outboxClaimLease))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it notifyentity.OutboxItem
			if err := rows.Scan(&it.ID, &it.RealmID, &it.Channel, &it.RecipientEnc, &it.Template, &it.PayloadEnc, &it.Status, &it.Attempts, &it.NextAttemptAt, &it.LastError); err != nil {
				return err
			}
			items = append(items, it)
		}
		return rows.Err()
	})
	return items, err
}

func (r *OutboxRepository) MarkSent(ctx context.Context, id uuid.UUID, sentAt time.Time) error {
	return database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE notification_outbox SET status = 'sent', sent_at = $1 WHERE id = $2
		`, sentAt, id)
		return err
	})
}

func (r *OutboxRepository) MarkRetryOrFailed(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error {
	return database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE notification_outbox
			SET attempts = $1, next_attempt_at = $2, status = $3, last_error = $4
			WHERE id = $5
		`, attempts, nextAttemptAt, status, lastErr, id)
		return err
	})
}
