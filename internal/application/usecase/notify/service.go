// Package notify implements application use cases for transactional notification enqueueing
// and background delivery with encrypted payloads and exponential backoff.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	notifyentity "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
)

var _ inbound.NotifyUseCase = (*Service)(nil)

// Service encrypts outbound notifications into the outbox and processes delivery retries.
type Service struct {
	repo   outbound.OutboxRepository
	cipher outbound.EnvelopeCipher
	sender outbound.EmailSender
	now    func() time.Time
}

// NewService constructs a notification outbox Service.
func NewService(repo outbound.OutboxRepository, cipher outbound.EnvelopeCipher, sender outbound.EmailSender) *Service {
	return &Service{
		repo:   repo,
		cipher: cipher,
		sender: sender,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// Enqueue validates recipient, encrypts recipient and payload using EnvelopeCipher, and queues the job.
func (s *Service) Enqueue(ctx context.Context, realmID *uuid.UUID, channel, recipient, templateName string, payload map[string]any) (uuid.UUID, error) {
	addr, err := mail.ParseAddress(strings.TrimSpace(recipient))
	if err != nil || addr.Address != strings.TrimSpace(recipient) {
		return uuid.Nil(), errors.New("invalid notification recipient email")
	}
	if templateName == "" {
		return uuid.Nil(), errors.New("template name is required")
	}
	if channel == "" {
		channel = "smtp"
	}

	id := uuid.NewV7()
	aad := notifyentity.OutboxAAD(realmID, id)
	recEnc, err := s.cipher.Encrypt(notifyentity.OutboxPurpose, aad, []byte(addr.Address))
	if err != nil {
		return uuid.Nil(), err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return uuid.Nil(), err
	}
	payEnc, err := s.cipher.Encrypt(notifyentity.OutboxPurpose, aad, payloadBytes)
	if err != nil {
		return uuid.Nil(), err
	}

	err = s.repo.Enqueue(ctx, notifyentity.OutboxItem{
		ID:            id,
		RealmID:       realmID,
		Channel:       channel,
		RecipientEnc:  recEnc,
		Template:      templateName,
		PayloadEnc:    payEnc,
		Status:        "pending",
		NextAttemptAt: s.now(),
	})
	if err != nil {
		return uuid.Nil(), err
	}
	return id, nil
}

// EnqueuePasswordReset implements inbound.RecoveryNotifier.
func (s *Service) EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, resetLink, realmName, locale string) error {
	_, err := s.Enqueue(ctx, &realmID, "smtp", recipientEmail, "password_reset", map[string]any{
		"link":   resetLink,
		"realm":  realmName,
		"locale": locale,
	})
	return err
}

// EnqueueEmailVerification implements inbound.VerificationNotifier.
func (s *Service) EnqueueEmailVerification(ctx context.Context, realmID uuid.UUID, recipientEmail, link, realmName, locale string, setPassword bool) error {
	_, err := s.Enqueue(ctx, &realmID, "smtp", recipientEmail, "email_verification", map[string]any{
		"link":         link,
		"realm":        realmName,
		"locale":       locale,
		"set_password": setPassword,
	})
	return err
}

// EnqueueEmailChangeConfirm implements inbound.EmailChangeNotifier.
func (s *Service) EnqueueEmailChangeConfirm(ctx context.Context, realmID uuid.UUID, newEmail, confirmLink, realmName, locale string) error {
	_, err := s.Enqueue(ctx, &realmID, "smtp", newEmail, "email_change_confirm", map[string]any{
		"link":   confirmLink,
		"realm":  realmName,
		"locale": locale,
	})
	return err
}

// EnqueueEmailChangeNotice implements inbound.EmailChangeNotifier.
func (s *Service) EnqueueEmailChangeNotice(ctx context.Context, realmID uuid.UUID, oldEmail, newEmail, approveLink, cancelLink, realmName, locale string) error {
	_, err := s.Enqueue(ctx, &realmID, "smtp", oldEmail, "email_change_notice", map[string]any{
		"new_email":    newEmail,
		"approve_link": approveLink,
		"cancel_link":  cancelLink,
		"realm":        realmName,
		"locale":       locale,
	})
	return err
}

// EnqueueEmailChangeCompleted implements inbound.EmailChangeNotifier.
func (s *Service) EnqueueEmailChangeCompleted(ctx context.Context, realmID uuid.UUID, oldEmail, newEmail, realmName, locale string) error {
	_, err := s.Enqueue(ctx, &realmID, "smtp", oldEmail, "email_change_completed", map[string]any{
		"new_email": newEmail,
		"realm":     realmName,
		"locale":    locale,
	})
	return err
}

// EnqueueMFAActivated implements inbound.MFANotifier.
func (s *Service) EnqueueMFAActivated(ctx context.Context, realmID uuid.UUID, recipientEmail, realmName, locale string) error {
	_, err := s.Enqueue(ctx, &realmID, "smtp", recipientEmail, "mfa_activated", map[string]any{
		"realm":  realmName,
		"locale": locale,
	})
	return err
}

// Run polls the outbox until ctx is canceled, delivering pending notifications in batches.
func (s *Service) Run(ctx context.Context, pollInterval time.Duration, logger inbound.NotifyLogger) {
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	process := func() {
		if _, err := s.ProcessBatch(ctx, 25); err != nil && logger != nil && ctx.Err() == nil {
			logger.Error("notification outbox batch failed", "error", err)
		}
	}
	process()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			process()
		}
	}
}

// ProcessBatch claims up to limit pending items, decrypts them, and delivers via EmailSender with exponential backoff.
func (s *Service) ProcessBatch(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = 25
	}
	sentCount := 0
	for range limit {
		if err := ctx.Err(); err != nil {
			return sentCount, err
		}
		it, err := s.repo.ClaimPending(ctx, s.now())
		if err != nil {
			return sentCount, err
		}
		if it == nil {
			break
		}
		aad := notifyentity.OutboxAAD(it.RealmID, it.ID)
		recBytes, err := s.cipher.Decrypt(notifyentity.OutboxPurpose, aad, it.RecipientEnc)
		if err != nil {
			if err := s.repo.MarkRetryOrFailed(ctx, it.ID, it.ClaimToken, notifyentity.MaxAttempts, s.now(), "failed", "decrypt recipient failed"); err != nil {
				return sentCount, err
			}
			continue
		}
		payBytes, err := s.cipher.Decrypt(notifyentity.OutboxPurpose, aad, it.PayloadEnc)
		if err != nil {
			if err := s.repo.MarkRetryOrFailed(ctx, it.ID, it.ClaimToken, notifyentity.MaxAttempts, s.now(), "failed", "decrypt payload failed"); err != nil {
				return sentCount, err
			}
			continue
		}

		var payload map[string]any
		_ = json.Unmarshal(payBytes, &payload)
		subject, body := notifyentity.RenderTemplate(it.Template, payload)

		sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = s.sender.SendSMTP(sendCtx, string(recBytes), subject, body)
		cancel()
		if err != nil {
			attempts := it.Attempts + 1
			status := "pending"
			next := s.now().Add(notifyentity.BackoffDuration(attempts))
			if attempts >= notifyentity.MaxAttempts {
				status = "failed"
			}
			if err := s.repo.MarkRetryOrFailed(ctx, it.ID, it.ClaimToken, attempts, next, status, notifyentity.TruncateErr(err.Error())); err != nil {
				return sentCount, err
			}
			continue
		}

		if err := s.repo.MarkSent(ctx, it.ID, it.ClaimToken, s.now()); err != nil {
			return sentCount, err
		}
		sentCount++
	}
	return sentCount, nil
}
