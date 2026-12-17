package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.VerificationTokenRepository = (*VerificationTokenRepository)(nil)

// VerificationTokenRepository implements outbound.VerificationTokenRepository over PostgreSQL.
type VerificationTokenRepository struct {
	pool *pgxpool.Pool
}

// NewVerificationTokenRepository creates a PostgreSQL-backed verification token repository.
func NewVerificationTokenRepository(pool *pgxpool.Pool) *VerificationTokenRepository {
	return &VerificationTokenRepository{pool: pool}
}

func (r *VerificationTokenRepository) IssueVerificationToken(ctx context.Context, realmID, userID uuid.UUID, targetValue string, tokenHash []byte, expiresAt time.Time) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND purpose = $3 AND consumed_at IS NULL`,
			realmID, userID, authentity.PurposeIdentifierVerification); err != nil {
			return fmt.Errorf("retire previous verification links: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO action_tokens (realm_id, user_id, purpose, target_value, token_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			realmID, userID, authentity.PurposeIdentifierVerification, targetValue, tokenHash, expiresAt); err != nil {
			return fmt.Errorf("insert verification token: %w", err)
		}
		return nil
	})
}

func (r *VerificationTokenRepository) PeekVerificationToken(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (authentity.VerificationToken, error) {
	var out authentity.VerificationToken
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT t.user_id, t.target_value,
			       EXISTS (SELECT 1 FROM user_credentials c
			               WHERE c.realm_id = t.realm_id AND c.user_id = t.user_id AND c.type = 'password')
			FROM action_tokens t
			WHERE t.realm_id = $1 AND t.purpose = $2 AND t.token_hash = $3
			  AND t.consumed_at IS NULL AND t.expires_at > clock_timestamp()`,
			realmID, authentity.PurposeIdentifierVerification, tokenHash).Scan(&out.UserID, &out.TargetValue, &out.HasPassword)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		return err
	})
	return out, err
}

func (r *VerificationTokenRepository) CompleteVerification(ctx context.Context, realmID uuid.UUID, tokenHash []byte, emailAttr, newHash string) (uuid.UUID, error) {
	var userID uuid.UUID
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var err error
		userID, _, _, err = lockActionTokenUserTx(ctx, tx, realmID, authentity.PurposeIdentifierVerification, tokenHash)
		if err != nil {
			return err
		}
		var target string
		err = tx.QueryRow(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp()
			RETURNING target_value`, realmID, authentity.PurposeIdentifierVerification, tokenHash).Scan(&target)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}

		var current string
		err = tx.QueryRow(ctx, `
			SELECT COALESCE(attributes ->> $3, '') FROM users
			WHERE realm_id = $1 AND id = $2`, realmID, userID, emailAttr).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(current), target) {
			return authentity.ErrActionTokenInvalid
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
				return authentity.ErrPasswordRequired
			}
		}

		if _, err := tx.Exec(ctx, `
			UPDATE users SET email_verified_at = COALESCE(email_verified_at, clock_timestamp())
			WHERE realm_id = $1 AND id = $2`, realmID, userID); err != nil {
			return fmt.Errorf("mark e-mail verified: %w", err)
		}
		return nil
	})
	return userID, err
}

func (r *VerificationTokenRepository) HasPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (bool, error) {
	var ok bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM user_credentials WHERE realm_id = $1 AND user_id = $2 AND type = 'password')`,
			realmID, userID).Scan(&ok)
	})
	return ok, err
}
