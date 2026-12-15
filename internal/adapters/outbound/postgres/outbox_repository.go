package postgres

import (
	"context"
	"errors"
	"time"
	"uuid"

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

// ClaimPending materializes a single candidate so the UPDATE cannot rescan the queue.
func (r *OutboxRepository) ClaimPending(ctx context.Context, now time.Time) (*notifyentity.OutboxItem, error) {
	var it notifyentity.OutboxItem
	err := database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			WITH due AS MATERIALIZED (
				SELECT id FROM notification_outbox
				WHERE status = 'pending' AND next_attempt_at <= $1
				  AND (lease_until IS NULL OR lease_until <= $1)
				ORDER BY next_attempt_at, id
				LIMIT 1 FOR UPDATE SKIP LOCKED
			)
			UPDATE notification_outbox o SET claim_token = uuidv7(), lease_until = $2
			FROM due WHERE o.id = due.id
			RETURNING o.id, o.realm_id, o.channel, o.recipient_enc, o.template, o.payload_enc,
					  o.status, o.attempts, o.next_attempt_at, o.last_error, o.claim_token
	    `, now, now.Add(outboxClaimLease)).Scan(&it.ID, &it.RealmID, &it.Channel, &it.RecipientEnc, &it.Template, &it.PayloadEnc, &it.Status, &it.Attempts, &it.NextAttemptAt, &it.LastError, &it.ClaimToken)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &it, nil
}

var errOutboxClaimLost = errors.New("outbox claim expired or superseded")

func (r *OutboxRepository) MarkSent(ctx context.Context, id, token uuid.UUID, sentAt time.Time) error {
	return r.finish(ctx, id, token, `UPDATE notification_outbox SET status='sent',sent_at=$3,claim_token=NULL,lease_until=NULL`, sentAt)
}

func (r *OutboxRepository) MarkRetryOrFailed(ctx context.Context, id, token uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error {
	return r.finish(ctx, id, token, `UPDATE notification_outbox SET attempts=$3,next_attempt_at=$4,status=$5,last_error=$6,claim_token=NULL,lease_until=NULL`, attempts, nextAttemptAt, status, lastErr)
}

func (r *OutboxRepository) finish(ctx context.Context, id, token uuid.UUID, query string, args ...any) error {
	return database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, query+` WHERE id=$1 AND claim_token=$2 AND status='pending' AND lease_until>clock_timestamp()`, append([]any{id, token}, args...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errOutboxClaimLost
		}
		return nil
	})
}
