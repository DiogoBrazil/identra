package notify

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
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
	if err := svc.EnqueuePasswordReset(ctx, realmID, "user@example.com", "https://id.example.test/realms/acme/reset-password?token=secret-reset-tok", "Acme", "pt-BR"); err != nil {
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

	// Verify anti-SSRF on SMTPSender
	if _, err := NewSMTPSender(SMTPConfig{Host: "169.254.169.254", Port: "25", From: "no-reply@example.com"}); err == nil {
		t.Fatal("expected anti-SSRF error for link-local SMTP host")
	}
}

func TestRenderPasswordResetTemplateLocalizesAndHeaderSafe(t *testing.T) {
	subject, body := renderTemplate("password_reset", map[string]any{
		"link": "https://id.example.test/realms/acme/reset-password?token=abc", "realm": "Acme", "locale": "pt-BR",
	})
	if !strings.Contains(subject, "Redefinição de senha") || !strings.Contains(body, "token=abc") {
		t.Fatalf("unexpected pt-BR template: %q / %q", subject, body)
	}
	if got := headerSafe("Evil\r\nBcc: victim@example.test"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("header injection not neutralized: %q", got)
	}
	if _, err := NewSMTPSender(SMTPConfig{Host: "smtp.example.test", Port: "587", From: "no-reply@example.test", TLSMode: "ssl3"}); err == nil {
		t.Fatal("expected invalid TLS mode to be rejected")
	}
}

// TestSMTPSenderPlaintextRelayUsesBareEnvelopeAddress covers the development relay setup (Mailpit):
// plaintext, no authentication, private host explicitly allowed, From with a display name.
func TestSMTPSenderPlaintextRelayUsesBareEnvelopeAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	commands := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		var got []string
		fmt.Fprint(conn, "220 test ESMTP\r\n")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				commands <- got
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if inData {
				if line == "." {
					inData = false
					fmt.Fprint(conn, "250 queued\r\n")
				}
				continue
			}
			got = append(got, line)
			switch {
			case strings.HasPrefix(line, "EHLO"):
				fmt.Fprint(conn, "250 test\r\n")
			case line == "DATA":
				inData = true
				fmt.Fprint(conn, "354 go\r\n")
			case line == "QUIT":
				fmt.Fprint(conn, "221 bye\r\n")
				commands <- got
				return
			default:
				fmt.Fprint(conn, "250 ok\r\n")
			}
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if _, err := NewSMTPSender(SMTPConfig{Host: "127.0.0.1", Port: port, From: "Identra <no-reply@example.test>", TLSMode: SMTPTLSNone}); err == nil {
		t.Fatal("a loopback relay must be refused unless private hosts are allowed")
	}
	sender, err := NewSMTPSender(SMTPConfig{Host: "127.0.0.1", Port: port, From: "Identra <no-reply@example.test>", TLSMode: SMTPTLSNone, AllowPrivateHost: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.SendSMTP(context.Background(), "user@example.test", "Assunto", "corpo"); err != nil {
		t.Fatalf("SendSMTP: %v", err)
	}
	got := strings.Join(<-commands, "\n")
	if !strings.Contains(got, "MAIL FROM:<no-reply@example.test>") || !strings.Contains(got, "RCPT TO:<user@example.test>") {
		t.Fatalf("unexpected SMTP envelope:\n%s", got)
	}
	if strings.Contains(got, "AUTH") {
		t.Fatalf("no AUTH expected without credentials:\n%s", got)
	}
}

func TestRenderEmailVerificationTemplateLocalizesAndAdaptsToPassword(t *testing.T) {
	link := "https://id.example.test/realms/acme/verify-email?token=abc"
	subject, body := renderTemplate("email_verification", map[string]any{"link": link, "realm": "Acme", "locale": "pt-BR", "set_password": true})
	if !strings.Contains(subject, "Confirme seu e-mail") || !strings.Contains(body, link) || !strings.Contains(body, "definir sua senha") {
		t.Fatalf("unexpected pt-BR set-password template: %q / %q", subject, body)
	}
	_, body = renderTemplate("email_verification", map[string]any{"link": link, "realm": "Acme", "locale": "pt-BR", "set_password": false})
	if strings.Contains(body, "senha") {
		t.Fatalf("confirm-only template must not mention a password: %q", body)
	}
	subject, body = renderTemplate("email_verification", map[string]any{"link": link, "realm": "Acme", "locale": "en", "set_password": true})
	if !strings.Contains(subject, "Confirm your e-mail") || !strings.Contains(body, "choose your password") {
		t.Fatalf("unexpected en template: %q / %q", subject, body)
	}
}
