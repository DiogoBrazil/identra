package notify

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	notifyentity "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
)

type memOutboxRepo struct {
	mu    sync.Mutex
	items map[uuid.UUID]notifyentity.OutboxItem
}

func newMemOutboxRepo() *memOutboxRepo {
	return &memOutboxRepo{items: make(map[uuid.UUID]notifyentity.OutboxItem)}
}

func (m *memOutboxRepo) Enqueue(_ context.Context, item notifyentity.OutboxItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[item.ID] = item
	return nil
}

func (m *memOutboxRepo) ClaimPending(_ context.Context, now time.Time) (*notifyentity.OutboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range m.items {
		if it.Status == "pending" && !it.NextAttemptAt.After(now) && it.ClaimToken == uuid.Nil() {
			it.ClaimToken = uuid.NewV7()
			m.items[it.ID] = it
			return &it, nil
		}
	}
	return nil, nil
}

func (m *memOutboxRepo) MarkSent(_ context.Context, id, token uuid.UUID, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.items[id]
	if it.ClaimToken != token {
		return errors.New("lost claim")
	}
	it.ClaimToken = uuid.Nil()
	it.Status = "sent"
	m.items[id] = it
	return nil
}

func (m *memOutboxRepo) MarkRetryOrFailed(_ context.Context, id, token uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	it := m.items[id]
	if it.ClaimToken != token {
		return errors.New("lost claim")
	}
	it.ClaimToken = uuid.Nil()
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
	cipher, _ := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	repo := newMemOutboxRepo()
	sender := &fakeSender{failNext: notifyentity.MaxAttempts}
	svc := NewService(repo, cipher, sender)

	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	realmID := uuid.NewV7()
	if err := svc.EnqueuePasswordReset(ctx, realmID, "user@example.com", "https://id.example.test/realms/acme/reset-password?token=secret-reset-tok", "Acme", "pt-BR"); err != nil {
		t.Fatalf("EnqueuePasswordReset: %v", err)
	}

	for _, it := range repo.items {
		if bytes.Contains(it.RecipientEnc, []byte("user@example.com")) || bytes.Contains(it.PayloadEnc, []byte("secret-reset-tok")) {
			t.Fatal("expected recipient and payload encrypted at rest in outbox")
		}
	}

	for i := range notifyentity.MaxAttempts {
		sent, err := svc.ProcessBatch(ctx, 10)
		if err != nil || sent != 0 {
			t.Fatalf("attempt %d unexpected result: sent=%d err=%v", i, sent, err)
		}
		now = now.Add(notifyentity.BackoffDuration(i+1) + time.Second)
	}
	for _, it := range repo.items {
		if it.Status != "failed" || it.Attempts != notifyentity.MaxAttempts {
			t.Fatalf("expected failed after %d attempts, got status=%s attempts=%d", notifyentity.MaxAttempts, it.Status, it.Attempts)
		}
	}

	sender.failNext = 0
	if err := svc.EnqueuePasswordReset(ctx, realmID, "ok@example.com", "https://id.example.test/realms/acme/reset-password?token=tok-2", "Acme", "en"); err != nil {
		t.Fatalf("EnqueuePasswordReset 2: %v", err)
	}
	sent, err := svc.ProcessBatch(ctx, 10)
	if err != nil || sent != 1 {
		t.Fatalf("expected 1 sent message, got sent=%d err=%v", sent, err)
	}

	if len(sender.sent) != 1 || !strings.Contains(sender.sent[0], "reset-password?token=tok-2") || !strings.Contains(sender.sent[0], "15 minutes") {
		t.Fatalf("expected localized reset link in delivered body, got %q", sender.sent)
	}
}

func TestRenderTemplatesLocalizeAndHeaderSafe(t *testing.T) {
	subject, body := notifyentity.RenderTemplate("password_reset", map[string]any{
		"link": "https://id.example.test/realms/acme/reset-password?token=abc", "realm": "Acme", "locale": "pt-BR",
	})
	if !strings.Contains(subject, "Redefinição de senha") || !strings.Contains(body, "token=abc") {
		t.Fatalf("unexpected pt-BR template: %q / %q", subject, body)
	}
	if got := notifyentity.HeaderSafe("Evil\r\nBcc: victim@example.test"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("header injection not neutralized: %q", got)
	}

	link := "https://id.example.test/realms/acme/verify-email?token=abc"
	subject, body = notifyentity.RenderTemplate("email_verification", map[string]any{"link": link, "realm": "Acme", "locale": "pt-BR", "set_password": true})
	if !strings.Contains(subject, "Confirme seu e-mail") || !strings.Contains(body, link) || !strings.Contains(body, "definir sua senha") {
		t.Fatalf("unexpected pt-BR set-password template: %q / %q", subject, body)
	}
	_, body = notifyentity.RenderTemplate("email_verification", map[string]any{"link": link, "realm": "Acme", "locale": "pt-BR", "set_password": false})
	if strings.Contains(body, "senha") {
		t.Fatalf("confirm-only template must not mention a password: %q", body)
	}
	subject, body = notifyentity.RenderTemplate("email_verification", map[string]any{"link": link, "realm": "Acme", "locale": "en", "set_password": true})
	if !strings.Contains(subject, "Confirm your e-mail") || !strings.Contains(body, "choose your password") {
		t.Fatalf("unexpected en template: %q / %q", subject, body)
	}
}

type slowDelivery func(string) error

func (f slowDelivery) SendSMTP(_ context.Context, recipient, _, _ string) error { return f(recipient) }

func TestSlowBatchLeavesUnsentJobsForOtherWorker(t *testing.T) {
	ctx := context.Background()
	repo := newMemOutboxRepo()
	cipher, err := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	delivered := make(map[string]int)
	other := NewService(repo, cipher, slowDelivery(func(recipient string) error { delivered[recipient]++; return nil }))
	slow := NewService(repo, cipher, slowDelivery(func(recipient string) error {
		delivered[recipient]++
		now = now.Add(25 * time.Second)
		if len(delivered) == 5 {
			// 125 seconds into the batch. The current job must still be exclusive,
			// while the remaining two are free for another worker.
			n, err := other.ProcessBatch(ctx, 25)
			if err != nil || n != 2 {
				t.Fatalf("second worker got %d jobs: %v", n, err)
			}
		}
		return nil
	}))
	slow.now = func() time.Time { return now }
	other.now = slow.now
	for _, r := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		if _, err := slow.Enqueue(ctx, nil, "smtp", r+"@example.test", "email_verification", nil); err != nil {
			t.Fatal(err)
		}
	}
	n, err := slow.ProcessBatch(ctx, 25)
	if n != 5 || err != nil || len(delivered) != 7 {
		t.Fatalf("first worker %d, deliveries %v, error %v", n, delivered, err)
	}
	for _, count := range delivered {
		if count != 1 {
			t.Fatal("duplicate delivery")
		}
	}
}
