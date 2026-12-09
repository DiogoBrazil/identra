package outbound

import (
	"context"
	"time"

	"github.com/google/uuid"

	notifyentity "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
)

// OutboxRepository persists and claims encrypted notification outbox jobs transactionally.
type OutboxRepository interface {
	Enqueue(ctx context.Context, item notifyentity.OutboxItem) error
	ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]notifyentity.OutboxItem, error)
	MarkSent(ctx context.Context, id uuid.UUID, sentAt time.Time) error
	MarkRetryOrFailed(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error
}

// EmailSender dispatches a decrypted e-mail message via an outbound transport (e.g., SMTP).
type EmailSender interface {
	SendSMTP(ctx context.Context, recipient, subject, body string) error
}
