// Package mail implements outbound e-mail delivery adapters.
package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"strings"
	"time"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	notifyentity "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
)

// SMTP transport security modes.
const (
	SMTPTLSStartTLS = "starttls" // STARTTLS is required before AUTH or DATA (default)
	SMTPTLSImplicit = "tls"      // implicit TLS (SMTPS, usually port 465)
	SMTPTLSNone     = "none"     // plaintext, development only
)

var _ outbound.EmailSender = (*SMTPSender)(nil)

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
		notifyentity.HeaderSafe(s.cfg.From),
		notifyentity.HeaderSafe(recipient),
		mime.QEncoding.Encode("utf-8", notifyentity.HeaderSafe(subject)),
		time.Now().UTC().Format(time.RFC1123Z),
		notifyentity.DotStuffSafe(body),
	)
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
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}
