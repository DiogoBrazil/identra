package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

const (
	PurposePasswordReset          = "password_reset"
	PurposeIdentifierVerification = "identifier_verification"
	passwordResetTTL              = 15 * time.Minute
)

var (
	ErrActionTokenInvalid = errors.New("action token is invalid, expired, or already consumed")
)

// RecoveryNotifier enqueues outbound recovery notifications without coupling auth to SMTP details.
type RecoveryNotifier interface {
	EnqueuePasswordReset(ctx context.Context, realmID uuid.UUID, recipientEmail, rawToken string) error
}

// ActionTokenRepository persists single-use action tokens for password resets and verification.
type ActionTokenRepository interface {
	CreateActionToken(ctx context.Context, realmID, userID uuid.UUID, purpose string, targetAttrID *uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time, auditEvent audit.Event) error
	ConsumeActionToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (uuid.UUID, *uuid.UUID, string, error)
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

// RecoveryService issues single-use recovery tokens (supporting both SMTP and e-mail-less realms)
// and completes password resets while revoking all existing sessions.
type RecoveryService struct {
	tokens   ActionTokenRepository
	authRepo Repository
	hasher   *crypto.PasswordHasher
	notifier RecoveryNotifier
	auditSvc *audit.Service
	now      func() time.Time
}

// NewRecoveryService constructs a RecoveryService.
func NewRecoveryService(
	tokens ActionTokenRepository,
	authRepo Repository,
	hasher *crypto.PasswordHasher,
	notifier RecoveryNotifier,
	auditSvc *audit.Service,
) *RecoveryService {
	return &RecoveryService{
		tokens:   tokens,
		authRepo: authRepo,
		hasher:   hasher,
		notifier: notifier,
		auditSvc: auditSvc,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// IssuePasswordResetToken creates a single-use password reset token (15m TTL).
// If recipientEmail is provided and a notifier is configured, it enqueues an encrypted SMTP message;
// otherwise the raw token is returned for controlled administrative out-of-band delivery.
func (s *RecoveryService) IssuePasswordResetToken(
	ctx context.Context,
	rl realm.Realm,
	userID uuid.UUID,
	recipientEmail string,
	actorType string,
	actorID *uuid.UUID,
) (string, error) {
	raw, hash, err := generateTokenPair()
	if err != nil {
		return "", err
	}
	ev := audit.Event{
		RealmID:      &rl.ID,
		EventType:    "auth.recovery.password_reset.issued",
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: "action_token",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.tokens.CreateActionToken(ctx, rl.ID, userID, PurposePasswordReset, nil, "", hash, s.now().Add(passwordResetTTL), ev); err != nil {
		return "", err
	}
	if recipientEmail != "" && s.notifier != nil {
		if err := s.notifier.EnqueuePasswordReset(ctx, rl.ID, recipientEmail, raw); err != nil {
			return "", err
		}
		return "", nil
	}
	return raw, nil
}

// CompletePasswordReset atomically consumes the reset token, enforces realm password policy,
// updates Argon2id credentials, and revokes all active SSO sessions for the user.
func (s *RecoveryService) CompletePasswordReset(ctx context.Context, rl realm.Realm, rawToken, newPassword string) error {
	minLen := effectiveMinPasswordLength(rl)
	if len([]rune(newPassword)) < minLen {
		return fmt.Errorf("%w: minimum length is %d", ErrWeakPassword, minLen)
	}
	if rawToken == "" {
		return ErrActionTokenInvalid
	}

	userID, _, _, err := s.tokens.ConsumeActionToken(ctx, rl.ID, PurposePasswordReset, hashBytes(rawToken))
	if err != nil {
		return err
	}

	newHash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}
	if err := s.authRepo.UpdatePasswordCredential(ctx, rl.ID, userID, newHash); err != nil {
		return err
	}

	ev := audit.Event{
		EventType:    "auth.recovery.password_reset.completed",
		ActorType:    "user",
		ActorID:      &userID,
		ResourceType: "user",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.authRepo.RevokeAllUserSessions(ctx, rl.ID, userID, ev)
}
