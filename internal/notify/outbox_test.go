package notify

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/crypto"
)

type memOutboxRepo struct {
	mu    sync.Mutex
	items map[uuid.UUID]OutboxItem
}

func newMemOutboxRepo() *memOutboxRepo {
	return &memOutboxRepo{items: make(map[uuid.UUID]OutboxItem)}
}

func (m *memOutboxRepo) Enqueue(_ context.Context, item OutboxItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[item.ID] = item
	return nil
}

func (m *memOutboxRepo) ClaimPendingBatch(_ context.Context, now time.Time, limit int) ([]OutboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []OutboxItem
	for _, it := range m.items {
		if it.Status == "pending" && !it.NextAttemptAt.After(now) {
			out = append(out, it)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *memOutboxRepo) MarkSent(_ context.Context, id uuid.UUID, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.items[id]
	it.Status = "sent"
	m.items[id] = it
	return nil
}

func (m *memOutboxRepo) MarkRetryOrFailed(_ context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.items[id]
	it.Attempts = attempts
	it.NextAttemptAt = nextAttemptAt
	it.Status = status
	it.LastError = lastErr
	m.items[id] = it
	return nil
}

type fakeSender struct {
	failNext int
	sent     []string
}

func (f *fakeSender) SendSMTP(_ context.Context, recipient, _, body string) error {
	if f.failNext > 0 {
		f.failNext--
		return errors.New("smtp temporary failure")
	}
	f.sent = append(f.sent, recipient+"|"+body)
	return nil
}

func TestOutboxEncryptionRetriesAndBackoff(t *testing.T) {
	ctx := context.Background()
	cipher, _ := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	repo := newMemOutboxRepo()
	sender := &fakeSender{failNext: maxAttempts}
	svc := NewService(repo, cipher, sender)

	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	realmID := uuid.New()
	if err := svc.EnqueuePasswordReset(ctx, realmID, "user@example.com", "secret-reset-tok"); err != nil {
		t.Fatalf("EnqueuePasswordReset: %v", err)
	}

	// Verify encrypted at rest
	for _, it := range repo.items {
		if bytes.Contains(it.RecipientEnc, []byte("user@example.com")) || bytes.Contains(it.PayloadEnc, []byte("secret-reset-tok")) {
			t.Fatal("expected recipient and payload encrypted at rest in outbox")
		}
	}

	// Retry 5 times with exponential backoff -> transitions to failed
	for i := range maxAttempts {
		sent, err := svc.ProcessBatch(ctx, 10)
		if err != nil || sent != 0 {
			t.Fatalf("attempt %d unexpected result: sent=%d err=%v", i, sent, err)
		}
		now = now.Add(backoffDuration(i+1) + time.Second)
	}
	for _, it := range repo.items {
		if it.Status != "failed" || it.Attempts != maxAttempts {
			t.Fatalf("expected failed after %d attempts, got status=%s attempts=%d", maxAttempts, it.Status, it.Attempts)
		}
	}

	// Enqueue a second message with working sender -> sent
	sender.failNext = 0
	if err := svc.EnqueuePasswordReset(ctx, realmID, "ok@example.com", "tok-2"); err != nil {
		t.Fatalf("EnqueuePasswordReset 2: %v", err)
	}
	sent, err := svc.ProcessBatch(ctx, 10)
	if err != nil || sent != 1 {
		t.Fatalf("expected 1 sent message, got sent=%d err=%v", sent, err)
	}

	// Verify anti-SSRF on SMTPSender
	if _, err := NewSMTPSender(SMTPConfig{Host: "169.254.169.254", Port: "25", From: "no-reply@example.com"}); err == nil {
		t.Fatal("expected anti-SSRF error for link-local SMTP host")
	}
}
