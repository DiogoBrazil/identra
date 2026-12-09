package auth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

const emailVerificationTTL = 24 * time.Hour

var (
	// ErrEmailNotVerified is returned after valid credentials when the user has not verified the
	// realm e-mail attribute yet. It is only reported once the password was proven.
	ErrEmailNotVerified = errors.New("e-mail address not verified")
	// ErrVerificationUnavailable means the realm has no e-mail attribute or the instance no SMTP.
	ErrVerificationUnavailable = errors.New("e-mail verification is not available for this realm")
	// ErrNoEmailAddress means the user has no value for the realm e-mail attribute.
	ErrNoEmailAddress = errors.New("user has no e-mail address")
	// ErrPasswordRequired means the verification link must also set the first password.
	ErrPasswordRequired = errors.New("a password must be chosen to complete verification")
)

// EmailVerificationRequired reports whether users of rl must verify their e-mail before signing in.
// It applies to every realm with an e-mail attribute; without one there is nothing to verify.
func EmailVerificationRequired(rl realm.Realm) bool {
	return rl.Settings.RecoveryEmailAttribute != ""
}

// VerificationNotifier enqueues e-mail verification messages.
type VerificationNotifier interface {
	EnqueueEmailVerification(ctx context.Context, realmID uuid.UUID, recipientEmail, link, realmName, locale string, setPassword bool) error
}

// VerificationToken describes a pending, unexpired verification link.
type VerificationToken struct {
	UserID      uuid.UUID
	TargetValue string
	HasPassword bool
}

// VerificationTokenRepository persists e-mail verification links in action_tokens.
type VerificationTokenRepository interface {
	// IssueVerificationToken consumes any pending verification link of the user and stores a new one.
	IssueVerificationToken(ctx context.Context, realmID, userID uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time, auditEvent audit.Event) error
	// PeekVerificationToken returns a pending token without consuming it.
	PeekVerificationToken(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (VerificationToken, error)
	// CompleteVerification consumes the token, checks the e-mail attribute still holds the verified
	// address, stores newHash when given and marks the e-mail verified, atomically.
	CompleteVerification(ctx context.Context, realmID uuid.UUID, tokenHash []byte, emailAttr, newHash string, auditEvent audit.Event) (uuid.UUID, error)
	HasPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (bool, error)
}

// PostgresVerificationTokenRepository implements VerificationTokenRepository over PostgreSQL.
type PostgresVerificationTokenRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresVerificationTokenRepository creates a PostgreSQL-backed verification token repository.
func NewPostgresVerificationTokenRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresVerificationTokenRepository {
	return &PostgresVerificationTokenRepository{pool: pool, auditSvc: auditSvc}
}

func (r *PostgresVerificationTokenRepository) IssueVerificationToken(ctx context.Context, realmID, userID uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND purpose = $3 AND consumed_at IS NULL`,
			realmID, userID, PurposeIdentifierVerification); err != nil {
			return fmt.Errorf("retire previous verification links: %w", err)
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `
			INSERT INTO action_tokens (realm_id, user_id, purpose, target_value, token_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id`, realmID, userID, PurposeIdentifierVerification, targetValue, tokenHash, expiresAt).Scan(&id); err != nil {
			return fmt.Errorf("insert verification token: %w", err)
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = id.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

func (r *PostgresVerificationTokenRepository) PeekVerificationToken(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (VerificationToken, error) {
	var out VerificationToken
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT t.user_id, t.target_value,
			       EXISTS (SELECT 1 FROM user_credentials c
			               WHERE c.realm_id = t.realm_id AND c.user_id = t.user_id AND c.type = 'password')
			FROM action_tokens t
			WHERE t.realm_id = $1 AND t.purpose = $2 AND t.token_hash = $3
			  AND t.consumed_at IS NULL AND t.expires_at > clock_timestamp()`,
			realmID, PurposeIdentifierVerification, tokenHash).Scan(&out.UserID, &out.TargetValue, &out.HasPassword)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrActionTokenInvalid
		}
		return err
	})
	return out, err
}

func (r *PostgresVerificationTokenRepository) CompleteVerification(ctx context.Context, realmID uuid.UUID, tokenHash []byte, emailAttr, newHash string, auditEvent audit.Event) (uuid.UUID, error) {
	var userID uuid.UUID
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var target string
		err := tx.QueryRow(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp()
			RETURNING user_id, target_value`, realmID, PurposeIdentifierVerification, tokenHash).Scan(&userID, &target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}

		// The link verifies one address: it stops working once the e-mail attribute changes.
		var current string
		err = tx.QueryRow(ctx, `
			SELECT COALESCE(attributes ->> $3, '') FROM users
			WHERE realm_id = $1 AND id = $2 FOR UPDATE`, realmID, userID, emailAttr).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(current), target) {
			return ErrActionTokenInvalid
		}

		if newHash != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_credentials (realm_id, user_id, type, secret_data)
				VALUES ($1, $2, 'password', $3)
				ON CONFLICT (realm_id, user_id, type)
				DO UPDATE SET secret_data = EXCLUDED.secret_data, updated_at = NOW()`, realmID, userID, newHash); err != nil {
				return fmt.Errorf("store password credential: %w", err)
			}
		} else {
			var hasPassword bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM user_credentials WHERE realm_id = $1 AND user_id = $2 AND type = 'password')`,
				realmID, userID).Scan(&hasPassword); err != nil {
				return err
			}
			if !hasPassword {
				return ErrPasswordRequired
			}
		}

		if _, err := tx.Exec(ctx, `
			UPDATE users SET email_verified_at = COALESCE(email_verified_at, clock_timestamp())
			WHERE realm_id = $1 AND id = $2`, realmID, userID); err != nil {
			return fmt.Errorf("mark e-mail verified: %w", err)
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ActorID = &userID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return userID, err
}

func (r *PostgresVerificationTokenRepository) HasPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (bool, error) {
	var ok bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM user_credentials WHERE realm_id = $1 AND user_id = $2 AND type = 'password')`,
			realmID, userID).Scan(&ok)
	})
	return ok, err
}

// VerificationService sends single-use e-mail verification links and completes them, setting the
// first password when the user does not have one yet.
type VerificationService struct {
	tokens      VerificationTokenRepository
	identitySvc *identity.Service
	hasher      *crypto.PasswordHasher
	notifier    VerificationNotifier
	rateLimiter *MultiDimRateLimiter
	publicBase  string
	now         func() time.Time
}

// NewVerificationService constructs a VerificationService. notifier may be nil when SMTP is not
// configured: links cannot be sent then, but pending ones can still be completed.
func NewVerificationService(
	tokens VerificationTokenRepository,
	identitySvc *identity.Service,
	hasher *crypto.PasswordHasher,
	notifier VerificationNotifier,
	rateLimiter *MultiDimRateLimiter,
	publicBaseURL string,
) *VerificationService {
	return &VerificationService{
		tokens:      tokens,
		identitySvc: identitySvc,
		hasher:      hasher,
		notifier:    notifier,
		rateLimiter: rateLimiter,
		publicBase:  strings.TrimRight(publicBaseURL, "/"),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

// CanSend reports whether verification e-mails can be delivered for rl.
func (s *VerificationService) CanSend(rl realm.Realm) bool {
	return s != nil && s.notifier != nil && EmailVerificationRequired(rl)
}

// SendVerification e-mails a fresh verification link to the user's e-mail attribute, retiring any
// previous link. actorType/actorID describe who triggered it for the audit trail.
func (s *VerificationService) SendVerification(ctx context.Context, rl realm.Realm, user identity.User, actorType string, actorID *uuid.UUID, authRequestID string) error {
	if !s.CanSend(rl) {
		return ErrVerificationUnavailable
	}
	recipient := identity.EmailAddress(user, rl.Settings.RecoveryEmailAttribute)
	if recipient == "" {
		return ErrNoEmailAddress
	}
	hasPassword, err := s.tokens.HasPasswordCredential(ctx, rl.ID, user.ID)
	if err != nil {
		return err
	}
	raw, hash, err := generateTokenPair()
	if err != nil {
		return err
	}
	ev := audit.Event{
		EventType:    "auth.email_verification.issued",
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "action_token",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.tokens.IssueVerificationToken(ctx, rl.ID, user.ID, strings.ToLower(recipient), hash, s.now().Add(emailVerificationTTL), ev); err != nil {
		return err
	}
	link := s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/verify-email?token=" + url.QueryEscape(raw)
	if authRequestID != "" {
		link += "&authRequestID=" + url.QueryEscape(authRequestID)
	}
	locale := rl.Theme.DefaultLocale
	if locale == "" {
		locale = "pt-BR"
	}
	return s.notifier.EnqueueEmailVerification(ctx, rl.ID, recipient, link, rl.DisplayName, locale, !hasPassword)
}

// ResendForUser re-sends the link to a user who proved their password but is still unverified.
func (s *VerificationService) ResendForUser(ctx context.Context, rl realm.Realm, userID uuid.UUID, clientIP, authRequestID string) error {
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, "verify:"+userID.String()) {
		return ErrRateLimited
	}
	user, err := s.identitySvc.GetUser(ctx, rl.ID, userID)
	if err != nil {
		return err
	}
	if user.EmailVerified() || !user.Enabled {
		return nil
	}
	return s.SendVerification(ctx, rl, user, "user", &user.ID, authRequestID)
}

// InspectToken reports whether rawToken is pending and whether completing it requires a password.
func (s *VerificationService) InspectToken(ctx context.Context, rl realm.Realm, rawToken string) (needsPassword bool, err error) {
	if rawToken == "" || len(rawToken) > maxResetTokenLen {
		return false, ErrActionTokenInvalid
	}
	tok, err := s.tokens.PeekVerificationToken(ctx, rl.ID, hashBytes(rawToken))
	if err != nil {
		return false, err
	}
	return !tok.HasPassword, nil
}

// CompleteVerification consumes rawToken and marks the e-mail verified. When the user has no
// password yet, newPassword is required and must satisfy the realm policy.
func (s *VerificationService) CompleteVerification(ctx context.Context, rl realm.Realm, rawToken, newPassword string) error {
	if !EmailVerificationRequired(rl) {
		return ErrVerificationUnavailable
	}
	needsPassword, err := s.InspectToken(ctx, rl, rawToken)
	if err != nil {
		return err
	}
	var newHash string
	if needsPassword {
		minLen := effectiveMinPasswordLength(rl)
		if len([]rune(newPassword)) < minLen {
			return fmt.Errorf("%w: minimum length is %d", ErrWeakPassword, minLen)
		}
		if newHash, err = s.hasher.Hash(ctx, newPassword); err != nil {
			return err
		}
	}
	ev := audit.Event{
		EventType:    "auth.email_verification.completed",
		ActorType:    "user",
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	_, err = s.tokens.CompleteVerification(ctx, rl.ID, hashBytes(rawToken), rl.Settings.RecoveryEmailAttribute, newHash, ev)
	return err
}
