package inbound

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// RecoveryNotifier enqueues outbound password reset notifications.
type RecoveryNotifier interface {
	EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, resetLink, realmName, locale string) error
}

// VerificationNotifier enqueues outbound e-mail verification notifications.
type VerificationNotifier interface {
	EnqueueEmailVerification(ctx context.Context, realmID uuid.UUID, recipientEmail, link, realmName, locale string, setPassword bool) error
}

// NotifyLogger is the minimal logger interface needed by the background outbox worker.
type NotifyLogger interface {
	Error(msg string, args ...any)
}

// NotifyUseCase manages transactional notification enqueueing and background delivery.
type NotifyUseCase interface {
	RecoveryNotifier
	VerificationNotifier
	Enqueue(ctx context.Context, realmID *uuid.UUID, channel, recipient, template string, payload map[string]any) (uuid.UUID, error)
	ProcessBatch(ctx context.Context, limit int) (int, error)
	Run(ctx context.Context, pollInterval time.Duration, logger NotifyLogger)
}
