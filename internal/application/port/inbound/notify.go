package inbound

import (
	"context"
	"time"
	"uuid"
)

// RecoveryNotifier enqueues outbound password reset notifications.
type RecoveryNotifier interface {
	EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, resetLink, realmName, locale string) error
}

// VerificationNotifier enqueues outbound e-mail verification notifications.
type VerificationNotifier interface {
	EnqueueEmailVerification(ctx context.Context, realmID uuid.UUID, recipientEmail, link, realmName, locale string, setPassword bool) error
}

// EmailChangeNotifier enqueues outbound notifications for pending e-mail changes.
type EmailChangeNotifier interface {
	EnqueueEmailChangeConfirm(ctx context.Context, realmID uuid.UUID, newEmail, confirmLink, realmName, locale string) error
	// EnqueueEmailChangeNotice warns the current address. approveLink is empty when its confirmation is
	// not required.
	EnqueueEmailChangeNotice(ctx context.Context, realmID uuid.UUID, oldEmail, newEmail, approveLink, cancelLink, realmName, locale string) error
	// EnqueueEmailChangeCompleted tells the previous address that the change took effect.
	EnqueueEmailChangeCompleted(ctx context.Context, realmID uuid.UUID, oldEmail, newEmail, realmName, locale string) error
}

// MFANotifier enqueues the security notice sent when a second factor is activated or replaced.
type MFANotifier interface {
	EnqueueMFAActivated(ctx context.Context, realmID uuid.UUID, recipientEmail, realmName, locale string) error
}

// NotifyLogger is the minimal logger interface needed by the background outbox worker.
type NotifyLogger interface {
	Error(msg string, args ...any)
}

// NotifyUseCase manages transactional notification enqueueing and background delivery.
type NotifyUseCase interface {
	RecoveryNotifier
	VerificationNotifier
	EmailChangeNotifier
	MFANotifier
	Enqueue(ctx context.Context, realmID *uuid.UUID, channel, recipient, template string, payload map[string]any) (uuid.UUID, error)
	ProcessBatch(ctx context.Context, limit int) (int, error)
	Run(ctx context.Context, pollInterval time.Duration, logger NotifyLogger)
}
