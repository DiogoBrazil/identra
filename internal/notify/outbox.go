package notify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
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

// claimLease keeps a claimed job invisible to other workers while it is being delivered.
const claimLease = 2 * time.Minute

// ClaimPendingBatch claims due jobs and leases them by pushing next_attempt_at forward in the same
// commit, so concurrent instances never deliver the same message twice.
func (r *PostgresOutboxRepository) ClaimPendingBatch(ctx context.Context, now time.Time, limit int) ([]OutboxItem, error) {
	var items []OutboxItem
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
		`, now, limit, now.Add(claimLease))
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

// EnqueuePasswordReset implements auth.RecoveryNotifier. The link carries the single-use token,
// so it is stored only inside the encrypted payload.
func (s *Service) EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, resetLink, realmName, locale string) error {
	return s.Enqueue(ctx, &realmID, recipientEmail, "password_reset", map[string]any{
		"link":   resetLink,
		"realm":  realmName,
		"locale": locale,
	})
}

// EnqueueEmailVerification implements auth.VerificationNotifier. setPassword selects the wording
// for users who still have to choose a password through the link.
func (s *Service) EnqueueEmailVerification(ctx context.Context, realmID uuid.UUID, recipientEmail, link, realmName, locale string, setPassword bool) error {
	return s.Enqueue(ctx, &realmID, recipientEmail, "email_verification", map[string]any{
		"link":         link,
		"realm":        realmName,
		"locale":       locale,
		"set_password": setPassword,
	})
}

// Run processes the outbox every interval until ctx ends.
func (s *Service) Run(ctx context.Context, interval time.Duration, logger interface {
	Error(msg string, args ...any)
}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := s.ProcessBatch(ctx, 20); err != nil && ctx.Err() == nil {
			logger.Error("notification outbox batch failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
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

		sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = s.sender.SendSMTP(sendCtx, string(recBytes), subject, body)
		cancel()
		if err != nil {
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
		link, _ := payload["link"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		if locale == "en" {
			return "Password reset — " + realmName,
				"We received a request to reset the password of your " + realmName + " account.\r\n\r\n" +
					"Open the link below within 15 minutes to choose a new password:\r\n" + link + "\r\n\r\n" +
					"The link works only once. If you did not ask for this, ignore this e-mail: your password stays the same.\r\n"
		}
		return "Redefinição de senha — " + realmName,
			"Recebemos uma solicitação para redefinir a senha da sua conta em " + realmName + ".\r\n\r\n" +
				"Abra o link abaixo em até 15 minutos para escolher uma nova senha:\r\n" + link + "\r\n\r\n" +
				"O link pode ser usado uma única vez. Se você não fez esta solicitação, ignore este e-mail: sua senha continua a mesma.\r\n"
	case "email_verification":
		link, _ := payload["link"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		setPassword, _ := payload["set_password"].(bool)
		if locale == "en" {
			action := "Open the link below within 24 hours to confirm your e-mail address:"
			if setPassword {
				action = "Open the link below within 24 hours to confirm your e-mail address and choose your password:"
			}
			return "Confirm your e-mail — " + realmName,
				"Your " + realmName + " account needs a confirmed e-mail address before you can sign in.\r\n\r\n" +
					action + "\r\n" + link + "\r\n\r\n" +
					"The link works only once. If you did not expect this e-mail, ignore it.\r\n"
		}
		action := "Abra o link abaixo em até 24 horas para confirmar seu e-mail:"
		if setPassword {
			action = "Abra o link abaixo em até 24 horas para confirmar seu e-mail e definir sua senha:"
		}
		return "Confirme seu e-mail — " + realmName,
			"Sua conta em " + realmName + " precisa de um e-mail confirmado antes do primeiro acesso.\r\n\r\n" +
				action + "\r\n" + link + "\r\n\r\n" +
				"O link pode ser usado uma única vez. Se você não esperava este e-mail, ignore-o.\r\n"
	default:
		return "Identra security notification", "Notification: " + name
	}
}

// headerSafe strips CR and LF so values cannot inject additional mail headers.
func headerSafe(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

func truncateErr(s string) string {
	if len(s) > 240 {
		return s[:240]
	}
	return s
}

// SMTP transport security modes.
const (
	SMTPTLSStartTLS = "starttls" // STARTTLS is required before AUTH or DATA (default)
	SMTPTLSImplicit = "tls"      // implicit TLS (SMTPS, usually port 465)
	SMTPTLSNone     = "none"     // plaintext, development only
)

// SMTPConfig configures an anti-SSRF hardened SMTP sender.
type SMTPConfig struct {
	Host             string
	Port             string
	Username         string
	Password         string
	From             string
	TLSMode          string
	AllowPrivateHost bool
}

// SMTPSender sends emails over SMTP with DNS/IP SSRF filtering and TLS.
type SMTPSender struct {
	cfg SMTPConfig
	// envelopeFrom is the bare address used in MAIL FROM; cfg.From may carry a display name.
	envelopeFrom string
}

// NewSMTPSender validates host configuration and returns an SMTPSender.
func NewSMTPSender(cfg SMTPConfig) (*SMTPSender, error) {
	if cfg.Host == "" || cfg.Port == "" || cfg.From == "" {
		return nil, errors.New("SMTP host, port, and from address are required")
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("invalid SMTP from address: %w", err)
	}
	switch cfg.TLSMode {
	case "":
		cfg.TLSMode = SMTPTLSStartTLS
	case SMTPTLSStartTLS, SMTPTLSImplicit, SMTPTLSNone:
	default:
		return nil, fmt.Errorf("invalid SMTP TLS mode %q", cfg.TLSMode)
	}
	if !cfg.AllowPrivateHost {
		if strings.EqualFold(cfg.Host, "localhost") {
			return nil, errors.New("localhost SMTP host blocked by anti-SSRF policy")
		}
		if addr, err := netip.ParseAddr(cfg.Host); err == nil && isPrivateOrLocal(addr) {
			return nil, fmt.Errorf("private/local SMTP IP %s blocked by anti-SSRF policy", addr)
		}
	}
	return &SMTPSender{cfg: cfg, envelopeFrom: from.Address}, nil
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

	tlsCfg := &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].String(), s.cfg.Port))
	if err != nil {
		return err
	}
	if s.cfg.TLSMode == SMTPTLSImplicit {
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return err
		}
		conn = tlsConn
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Quit() }()

	if s.cfg.TLSMode == SMTPTLSStartTLS {
		// Required, not opportunistic: a stripped STARTTLS must not leak reset links.
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if s.cfg.Username != "" {
		auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(s.envelopeFrom); err != nil {
		return err
	}
	if err := c.Rcpt(recipient); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n",
		headerSafe(s.cfg.From), headerSafe(recipient), mime.QEncoding.Encode("utf-8", headerSafe(subject)), time.Now().UTC().Format(time.RFC1123Z), dotStuffSafe(body))
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return err
	}
	return wc.Close()
}

// dotStuffSafe normalizes bare line feeds; net/smtp's data writer performs dot-stuffing.
func dotStuffSafe(body string) string {
	return strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
}

func isPrivateOrLocal(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified()
}
