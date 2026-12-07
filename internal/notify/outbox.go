package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

const (
	outboxPurpose = "notification_outbox"
	maxAttempts   = 5
)

// OutboxItem represents a persisted encrypted notification queued for delivery.
type OutboxItem struct {
	ID            uuid.UUID
	RealmID       *uuid.UUID
	Channel       string
	RecipientEnc  []byte
	Template      string
	PayloadEnc    []byte
	Status        string
	Attempts      int
	NextAttemptAt time.Time
	LastError     string
}

// OutboxRepository persists and claims outbox jobs transactionally.
type OutboxRepository interface {
	Enqueue(ctx context.Context, item OutboxItem) error
	ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]OutboxItem, error)
	MarkSent(ctx context.Context, id uuid.UUID, sentAt time.Time) error
	MarkRetryOrFailed(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error
}

// Sender dispatches a decrypted notification message.
type Sender interface {
	SendSMTP(ctx context.Context, recipient, subject, body string) error
}

// PostgresOutboxRepository implements OutboxRepository over PostgreSQL 19 with SKIP LOCKED.
type PostgresOutboxRepository struct {
	pool *pgxpool.Pool
}

// NewPostgresOutboxRepository creates a PostgreSQL outbox repository.
func NewPostgresOutboxRepository(pool *pgxpool.Pool) *PostgresOutboxRepository {
	return &PostgresOutboxRepository{pool: pool}
}

func (r *PostgresOutboxRepository) Enqueue(ctx context.Context, item OutboxItem) error {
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

func (r *PostgresOutboxRepository) ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]OutboxItem, error) {
	var items []OutboxItem
	err := database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, channel, recipient_enc, template, payload_enc, status, attempts, next_attempt_at, last_error
			FROM notification_outbox
			WHERE status = 'pending' AND next_attempt_at <= $1
			ORDER BY next_attempt_at ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		`, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it OutboxItem
			if err := rows.Scan(&it.ID, &it.RealmID, &it.Channel, &it.RecipientEnc, &it.Template, &it.PayloadEnc, &it.Status, &it.Attempts, &it.NextAttemptAt, &it.LastError); err != nil {
				return err
			}
			items = append(items, it)
		}
		return rows.Err()
	})
	return items, err
}

func (r *PostgresOutboxRepository) MarkSent(ctx context.Context, id uuid.UUID, sentAt time.Time) error {
	return database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE notification_outbox SET status = 'sent', sent_at = $1 WHERE id = $2
		`, sentAt, id)
		return err
	})
}

func (r *PostgresOutboxRepository) MarkRetryOrFailed(ctx context.Context, id uuid.UUID, attempts int, nextAttemptAt time.Time, status, lastErr string) error {
	return database.WithinGlobalNotifyTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE notification_outbox
			SET attempts = $1, next_attempt_at = $2, status = $3, last_error = $4
			WHERE id = $5
		`, attempts, nextAttemptAt, status, lastErr, id)
		return err
	})
}

// Service encrypts outbound notifications into the PostgreSQL outbox and processes retries.
type Service struct {
	repo   OutboxRepository
	cipher *crypto.EnvelopeCipher
	sender Sender
	now    func() time.Time
}

// NewService constructs a notification outbox Service.
func NewService(repo OutboxRepository, cipher *crypto.EnvelopeCipher, sender Sender) *Service {
	return &Service{
		repo:   repo,
		cipher: cipher,
		sender: sender,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// Enqueue validates recipient, encrypts recipient and payload using EnvelopeCipher, and queues the job.
func (s *Service) Enqueue(ctx context.Context, realmID *uuid.UUID, recipient, templateName string, payload map[string]any) error {
	addr, err := mail.ParseAddress(strings.TrimSpace(recipient))
	if err != nil || addr.Address != strings.TrimSpace(recipient) {
		return errors.New("invalid notification recipient email")
	}
	if templateName == "" {
		return errors.New("template name is required")
	}

	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	aad := outboxAAD(realmID, id)
	recEnc, err := s.cipher.Encrypt(outboxPurpose, aad, []byte(addr.Address))
	if err != nil {
		return err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	payEnc, err := s.cipher.Encrypt(outboxPurpose, aad, payloadBytes)
	if err != nil {
		return err
	}

	return s.repo.Enqueue(ctx, OutboxItem{
		ID:            id,
		RealmID:       realmID,
		Channel:       "smtp",
		RecipientEnc:  recEnc,
		Template:      templateName,
		PayloadEnc:    payEnc,
		Status:        "pending",
		NextAttemptAt: s.now(),
	})
}

// EnqueuePasswordReset implements auth.RecoveryNotifier.
func (s *Service) EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, rawToken string) error {
	return s.Enqueue(ctx, &realmID, recipientEmail, "password_reset", map[string]any{
		"token": rawToken,
	})
}

// ProcessBatch claims up to limit due jobs, dispatches them, and applies exponential backoff on failures.
func (s *Service) ProcessBatch(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		limit = 20
	}
	now := s.now()
	items, err := s.repo.ClaimPendingBatch(ctx, now, limit)
	if err != nil {
		return 0, err
	}

	sentCount := 0
	for _, it := range items {
		aad := outboxAAD(it.RealmID, it.ID)
		recBytes, err := s.cipher.Decrypt(outboxPurpose, aad, it.RecipientEnc)
		if err != nil {
			_ = s.repo.MarkRetryOrFailed(ctx, it.ID, maxAttempts, now, "failed", "decrypt recipient failed")
			continue
		}
		payBytes, err := s.cipher.Decrypt(outboxPurpose, aad, it.PayloadEnc)
		if err != nil {
			_ = s.repo.MarkRetryOrFailed(ctx, it.ID, maxAttempts, now, "failed", "decrypt payload failed")
			continue
		}

		var payload map[string]any
		_ = json.Unmarshal(payBytes, &payload)
		subject, body := renderTemplate(it.Template, payload)

		if err := s.sender.SendSMTP(ctx, string(recBytes), subject, body); err != nil {
			attempts := it.Attempts + 1
			status := "pending"
			next := now.Add(backoffDuration(attempts))
			if attempts >= maxAttempts {
				status = "failed"
			}
			_ = s.repo.MarkRetryOrFailed(ctx, it.ID, attempts, next, status, truncateErr(err.Error()))
			continue
		}

		if err := s.repo.MarkSent(ctx, it.ID, now); err == nil {
			sentCount++
		}
	}
	return sentCount, nil
}

func backoffDuration(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	shift := min(attempts-1, 6)
	return 30 * time.Second * time.Duration(1<<shift)
}

func outboxAAD(realmID *uuid.UUID, id uuid.UUID) []byte {
	r := "global"
	if realmID != nil {
		r = realmID.String()
	}
	return []byte("outbox:" + r + ":" + id.String())
}

func renderTemplate(name string, payload map[string]any) (string, string) {
	switch name {
	case "password_reset":
		tok, _ := payload["token"].(string)
		return "Password reset instructions", "Use the single-use verification token: " + tok
	default:
		return "Identra security notification", "Notification: " + name
	}
}

func truncateErr(s string) string {
	if len(s) > 240 {
		return s[:240]
	}
	return s
}

// SMTPConfig configures an anti-SSRF hardened SMTP sender.
type SMTPConfig struct {
	Host             string
	Port             string
	Username         string
	Password         string
	From             string
	AllowPrivateHost bool
}

// SMTPSender sends emails over SMTP with DNS/IP SSRF filtering and TLS.
type SMTPSender struct {
	cfg SMTPConfig
}

// NewSMTPSender validates host configuration and returns an SMTPSender.
func NewSMTPSender(cfg SMTPConfig) (*SMTPSender, error) {
	if cfg.Host == "" || cfg.Port == "" || cfg.From == "" {
		return nil, errors.New("SMTP host, port, and from address are required")
	}
	if !cfg.AllowPrivateHost {
		if strings.EqualFold(cfg.Host, "localhost") {
			return nil, errors.New("localhost SMTP host blocked by anti-SSRF policy")
		}
		if addr, err := netip.ParseAddr(cfg.Host); err == nil && isPrivateOrLocal(addr) {
			return nil, fmt.Errorf("private/local SMTP IP %s blocked by anti-SSRF policy", addr)
		}
	}
	return &SMTPSender{cfg: cfg}, nil
}

func (s *SMTPSender) SendSMTP(ctx context.Context, recipient, subject, body string) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", s.cfg.Host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("resolve SMTP host: %w", err)
	}
	if !s.cfg.AllowPrivateHost {
		for _, ip := range ips {
			if isPrivateOrLocal(ip) {
				return fmt.Errorf("SMTP resolved IP %s blocked by anti-SSRF policy", ip)
			}
		}
	}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), s.cfg.Port))
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Quit() }()

	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if s.cfg.Username != "" {
		auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(s.cfg.From); err != nil {
		return err
	}
	if err := c.Rcpt(recipient); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s.cfg.From, recipient, subject, body)
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return err
	}
	return wc.Close()
}

func isPrivateOrLocal(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified()
}
