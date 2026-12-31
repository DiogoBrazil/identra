package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.ActionTokenRepository = (*ActionTokenRepository)(nil)

// ActionTokenRepository implements outbound.ActionTokenRepository over PostgreSQL 19 within WithinRealmTx.
type ActionTokenRepository struct {
	pool *pgxpool.Pool
}

// NewActionTokenRepository creates a PostgreSQL-backed action token repository.
func NewActionTokenRepository(pool *pgxpool.Pool) *ActionTokenRepository {
	return &ActionTokenRepository{pool: pool}
}

func (r *ActionTokenRepository) CreateActionToken(
	ctx context.Context,
	realmID, userID uuid.UUID,
	purpose string,
	targetAttrID *uuid.UUID,
	targetValue string,
	tokenHash []byte,
	expiresAt time.Time,
) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO action_tokens (realm_id, user_id, purpose, target_attribute_id, target_value, token_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, realmID, userID, purpose, targetAttrID, targetValue, tokenHash, expiresAt)
		if err != nil {
			return fmt.Errorf("insert action token: %w", err)
		}
		return nil
	})
}

func (r *ActionTokenRepository) ConsumeActionToken(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (uuid.UUID, *uuid.UUID, string, error) {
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
			return authentity.ErrActionTokenInvalid
		}
		return nil
	})
	return userID, targetAttrID, targetVal, err
}

func (r *ActionTokenRepository) ActionTokenValid(ctx context.Context, realmID uuid.UUID, purpose string, tokenHash []byte) (bool, error) {
	var ok bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM action_tokens
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp())`, realmID, purpose, tokenHash).Scan(&ok)
	})
	return ok, err
}

// lockActionTokenUserTx finds the user of a live token and locks them. The token itself is neither
// locked nor consumed, so the caller checks it again when consuming it (see lockUserTx for the order).
func lockActionTokenUserTx(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, purpose string, tokenHash []byte) (userID uuid.UUID, enabled bool, rawAttrs []byte, err error) {
	err = tx.QueryRow(ctx, `
		SELECT user_id FROM action_tokens
		WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
		  AND consumed_at IS NULL AND expires_at > clock_timestamp()`, realmID, purpose, tokenHash).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return userID, false, nil, authentity.ErrActionTokenInvalid
	}
	if err != nil {
		return userID, false, nil, err
	}
	enabled, rawAttrs, err = lockUserTx(ctx, tx, realmID, userID)
	if errors.Is(err, identityentity.ErrUserNotFound) {
		err = authentity.ErrActionTokenInvalid
	}
	return userID, enabled, rawAttrs, err
}

// ResetPassword consumes a reset token, replaces the password and ends every session. A token whose
// recipient is no longer the user's recovery address (emailAttr) is refused: changing the address
// retires links mailed to the old one. The e-mail is then marked verified, as the link proved it.
func (r *ActionTokenRepository) ResetPassword(ctx context.Context, realmID uuid.UUID, tokenHash []byte, newHash, emailAttr string) (uuid.UUID, []authentity.LogoutTarget, error) {
	var userID uuid.UUID
	var targets []authentity.LogoutTarget
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var err error
		userID, _, _, err = lockActionTokenUserTx(ctx, tx, realmID, authentity.PurposePasswordReset, tokenHash)
		if err != nil {
			return err
		}
		// Whoever knew the old password may have requested it.
		if _, err := cancelPendingEmailChangeTx(ctx, tx, realmID, userID, authentity.EmailChangeCancelledByPasswordReset); err != nil {
			return err
		}
		var target *string
		err = tx.QueryRow(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND purpose = $2 AND token_hash = $3
			  AND consumed_at IS NULL AND expires_at > clock_timestamp()
			RETURNING target_value`, realmID, authentity.PurposePasswordReset, tokenHash).Scan(&target)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrActionTokenInvalid
		}
		if err != nil {
			return err
		}
		// Tokens issued before target_value was recorded carry none and are not bound to an address.
		if target != nil && *target != "" && emailAttr != "" {
			var stillRecipient bool
			err := tx.QueryRow(ctx, `
				SELECT lower(btrim(COALESCE(attributes ->> $3, ''))) = lower($4)
				FROM users WHERE realm_id = $1 AND id = $2`,
				realmID, userID, emailAttr, *target).Scan(&stillRecipient)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && !stillRecipient {
				return authentity.ErrActionTokenInvalid
			}
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND purpose = $3 AND consumed_at IS NULL`,
			realmID, userID, authentity.PurposePasswordReset); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_credentials (realm_id, user_id, type, secret_data)
			VALUES ($1, $2, 'password', $3)
			ON CONFLICT (realm_id, user_id, type)
			DO UPDATE SET secret_data = EXCLUDED.secret_data, updated_at = NOW()`, realmID, userID, newHash); err != nil {
			return fmt.Errorf("update password credential: %w", err)
		}
		if target != nil && *target != "" && emailAttr != "" {
			if _, err := tx.Exec(ctx, `
				UPDATE users SET email_verified_at = COALESCE(email_verified_at, clock_timestamp())
				WHERE realm_id = $1 AND id = $2 AND lower(btrim(COALESCE(attributes ->> $3, ''))) = lower($4)`,
				realmID, userID, emailAttr, *target); err != nil {
				return fmt.Errorf("mark e-mail verified: %w", err)
			}
		}
		_, t, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{UserID: userID})
		if err != nil {
			return err
		}
		targets = t
		return nil
	})
	return userID, targets, err
}
