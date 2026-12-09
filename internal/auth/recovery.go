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

const (
	PurposePasswordReset          = "password_reset"
	PurposeIdentifierVerification = "identifier_verification"
	passwordResetTTL              = 15 * time.Minute
)

var (
	ErrActionTokenInvalid  = errors.New("action token is invalid, expired, or already consumed")
	ErrRecoveryUnavailable = errors.New("password recovery is not available for this realm")
)

// RecoveryNotifier enqueues outbound recovery notifications without coupling auth to SMTP details.
type RecoveryNotifier interface {
	EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, resetLink, realmName, locale string) error
}

// ActionTokenRepository persists single-use action tokens for password resets and verification.
type ActionTokenRepository interface {
	CreateActionToken(ctx context.Context, realmID, userID uuid.UUID, purpose string, targetAttrID *uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time, auditEvent audit.Event) error
	ConsumeActionToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (uuid.UUID, *uuid.UUID, string, error)
	// ActionTokenValid reports whether an unconsumed, unexpired token exists (no side effects).
	ActionTokenValid(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (bool, error)
	// ResetPassword consumes a password reset token, replaces the password and terminates every
	// session of the user with all their tokens, atomically.
	ResetPassword(ctx context.Context, realmID uuid.UUID, tokenHash []byte, newHash string, auditEvent audit.Event) (uuid.UUID, []LogoutTarget, error)
}

// PostgresActionTokenRepository implements ActionTokenRepository over PostgreSQL 19 within WithinRealmTx.
type PostgresActionTokenRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresActionTokenRepository creates a PostgreSQL-backed action token repository.
func NewPostgresActionTokenRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresActionTokenRepository {
	return &PostgresActionTokenRepository{pool: pool, auditSvc: auditSvc}
}

func (r *PostgresActionTokenRepository) CreateActionToken(
	ctx context.Context,
	realmID, userID uuid.UUID,
	purpose string,
	targetAttrID *uuid.UUID,
	targetValue string,
	tokenHash []byte,
	expiresAt time.Time,
	auditEvent audit.Event,
) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			INSERT INTO action_tokens (realm_id, user_id, purpose, target_attribute_id, target_value, token_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id
		`, realmID, userID, purpose, targetAttrID, targetValue, tokenHash, expiresAt).Scan(&id)
		if err != nil {
			return fmt.Errorf("insert action token: %w", err)
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = id.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

func (r *PostgresActionTokenRepository) ConsumeActionToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (uuid.UUID, *uuid.UUID, string, error) {
	var userID uuid.UUID
	var targetAttrID *uuid.UUID
	var targetVal string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE action_tokens
			SET consumed_at = NOW()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > NOW()
			RETURNING user_id, target_attribute_id, target_value
		`, realmID, purpose, tokenHash).Scan(&userID, &targetAttrID, &targetVal)
		if err != nil {
			return ErrActionTokenInvalid
		}
		return nil
	})
	return userID, targetAttrID, targetVal, err
}

func (r *PostgresActionTokenRepository) ActionTokenValid(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (bool, error) {
	var ok bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM action_tokens
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp())`, realmID, purpose, tokenHash).Scan(&ok)
	})
	return ok, err
}

func (r *PostgresActionTokenRepository) ResetPassword(ctx context.Context, realmID uuid.UUID, tokenHash []byte, newHash string, auditEvent audit.Event) (uuid.UUID, []LogoutTarget, error) {
	var userID uuid.UUID
	var targets []LogoutTarget
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp()
			RETURNING user_id`, realmID, PurposePasswordReset, tokenHash).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		// Any other outstanding reset link for the user stops working with this one.
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND purpose = $3 AND consumed_at IS NULL`,
			realmID, userID, PurposePasswordReset); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_credentials (realm_id, user_id, type, secret_data)
			VALUES ($1, $2, 'password', $3)
			ON CONFLICT (realm_id, user_id, type)
			DO UPDATE SET secret_data = EXCLUDED.secret_data, updated_at = NOW()`, realmID, userID, newHash); err != nil {
			return fmt.Errorf("update password credential: %w", err)
		}
		// The reset link reached the realm e-mail address, which proves the user controls it.
		if _, err := tx.Exec(ctx, `
			UPDATE users SET email_verified_at = COALESCE(email_verified_at, clock_timestamp())
			WHERE realm_id = $1 AND id = $2`, realmID, userID); err != nil {
			return fmt.Errorf("mark e-mail verified: %w", err)
		}
		_, t, err := RevokeSessionsTx(ctx, tx, realmID, SessionScope{UserID: userID})
		if err != nil {
			return err
		}
		targets = t
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ActorID = &userID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return userID, targets, err
}

// RecoveryService implements self-service password reset by e-mail: single-use links with a short
// TTL, anti-enumeration responses, and an atomic reset that ends every session of the user.
type RecoveryService struct {
	tokens      ActionTokenRepository
	identitySvc *identity.Service
	hasher      *crypto.PasswordHasher
	notifier    RecoveryNotifier
	rateLimiter *MultiDimRateLimiter
	logout      LogoutNotifier
	publicBase  string
	now         func() time.Time
}

// NewRecoveryService constructs a RecoveryService. publicBaseURL builds the links sent by e-mail.
func NewRecoveryService(
	tokens ActionTokenRepository,
	identitySvc *identity.Service,
	hasher *crypto.PasswordHasher,
	notifier RecoveryNotifier,
	rateLimiter *MultiDimRateLimiter,
	publicBaseURL string,
) *RecoveryService {
	return &RecoveryService{
		tokens:      tokens,
		identitySvc: identitySvc,
		hasher:      hasher,
		notifier:    notifier,
		rateLimiter: rateLimiter,
		publicBase:  strings.TrimRight(publicBaseURL, "/"),
		now:         func() time.Time { return time.Now().UTC() },
	}
}

// SetLogoutNotifier attaches the back-channel logout dispatcher used after a reset ends sessions.
func (s *RecoveryService) SetLogoutNotifier(n LogoutNotifier) {
	s.logout = n
}

// Available reports whether the realm offers "forgot password": enabled by the realm, an e-mail
// attribute configured, and SMTP delivery wired into this instance.
func (s *RecoveryService) Available(rl realm.Realm) bool {
	return s != nil && s.notifier != nil && rl.Settings.PasswordResetEnabled && rl.Settings.RecoveryEmailAttribute != ""
}

// RequestPasswordReset e-mails a reset link when identifier matches an enabled user with a recovery
// e-mail. It returns nil whether or not a user matched, so callers cannot enumerate accounts;
// only rate limiting (ErrRateLimited) and unavailability are reported.
func (s *RecoveryService) RequestPasswordReset(ctx context.Context, rl realm.Realm, identifier, clientIP, authRequestID string) error {
	if !s.Available(rl) {
		return ErrRecoveryUnavailable
	}
	if s.rateLimiter != nil && !s.rateLimiter.AllowAttempt(rl.ID, clientIP, "reset:"+identifier) {
		return ErrRateLimited
	}
	user, err := s.identitySvc.LookupByLoginIdentifier(ctx, rl.ID, identifier)
	if err != nil || !user.Enabled {
		return nil
	}
	recipient, _ := user.Attributes[rl.Settings.RecoveryEmailAttribute].(string)
	if strings.TrimSpace(recipient) == "" {
		return nil
	}

	raw, hash, err := generateTokenPair()
	if err != nil {
		return err
	}
	ev := audit.Event{
		RealmID:      &rl.ID,
		EventType:    "auth.recovery.password_reset.issued",
		ActorType:    "user",
		ActorID:      &user.ID,
		ResourceType: "action_token",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.tokens.CreateActionToken(ctx, rl.ID, user.ID, PurposePasswordReset, nil, "", hash, s.now().Add(passwordResetTTL), ev); err != nil {
		return err
	}
	link := s.publicBase + "/realms/" + url.PathEscape(rl.Slug) + "/reset-password?token=" + url.QueryEscape(raw)
	if authRequestID != "" {
		link += "&authRequestID=" + url.QueryEscape(authRequestID)
	}
	locale := rl.Theme.DefaultLocale
	if locale == "" {
		locale = "pt-BR"
	}
	return s.notifier.EnqueuePasswordReset(ctx, rl.ID, recipient, link, rl.DisplayName, locale)
}

// ResetTokenValid reports whether rawToken can still be used (to render the reset form).
func (s *RecoveryService) ResetTokenValid(ctx context.Context, rl realm.Realm, rawToken string) bool {
	if rawToken == "" || len(rawToken) > 256 {
		return false
	}
	ok, err := s.tokens.ActionTokenValid(ctx, rl.ID, PurposePasswordReset, hashBytes(rawToken))
	return err == nil && ok
}

// CompletePasswordReset consumes the token, enforces the realm password policy, replaces the
// Argon2id credential and terminates every session and token of the user in one transaction.
func (s *RecoveryService) CompletePasswordReset(ctx context.Context, rl realm.Realm, rawToken, newPassword string) error {
	minLen := effectiveMinPasswordLength(rl)
	if len([]rune(newPassword)) < minLen {
		return fmt.Errorf("%w: minimum length is %d", ErrWeakPassword, minLen)
	}
	// Reject unknown tokens before paying for Argon2id.
	if !s.ResetTokenValid(ctx, rl, rawToken) {
		return ErrActionTokenInvalid
	}
	newHash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	ev := audit.Event{
		EventType:    "auth.recovery.password_reset.completed",
		ActorType:    "user",
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	_, targets, err := s.tokens.ResetPassword(ctx, rl.ID, hashBytes(rawToken), newHash, ev)
	if err != nil {
		return err
	}
	if s.logout != nil && len(targets) > 0 {
		s.logout.NotifyLogout(ctx, rl.ID, rl.Slug, targets)
	}
	return nil
}
