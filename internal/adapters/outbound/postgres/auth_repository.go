package postgres

import (
	"context"
	"encoding/json"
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

var _ outbound.AuthRepository = (*AuthRepository)(nil)

// AuthRepository implements outbound.AuthRepository over PostgreSQL 19 within WithinRealmTx.
type AuthRepository struct {
	pool *pgxpool.Pool
}

// NewAuthRepository creates a PostgreSQL-backed auth repository.
func NewAuthRepository(pool *pgxpool.Pool) *AuthRepository {
	return &AuthRepository{pool: pool}
}

func (r *AuthRepository) GetPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (string, error) {
	var secretData string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT secret_data
			FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'password'
		`, realmID, userID).Scan(&secretData)
		if errors.Is(err, pgx.ErrNoRows) {
			return authentity.ErrInvalidCredentials
		}
		return err
	})
	return secretData, err
}

func (r *AuthRepository) UpdatePasswordCredential(ctx context.Context, realmID, userID uuid.UUID, verifiedHash, newHash string) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return lockVerifiedPassword(ctx, tx, realmID, userID, verifiedHash, newHash)
	})
}

func (r *AuthRepository) CreateSession(ctx context.Context, realmID uuid.UUID, session authentity.Session, verifiedHash, rehash string) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var userID uuid.UUID
		if err := tx.QueryRow(ctx, `
			SELECT u.id FROM users u JOIN realms r ON r.id = u.realm_id
			WHERE u.realm_id = $1 AND u.id = $2 AND u.enabled AND r.status = 'active'
			  AND (r.settings->>'mfa_policy' IS DISTINCT FROM 'required' OR 'otp' = ANY($3::text[]))
			  AND (u.locked_until IS NULL OR u.locked_until <= clock_timestamp()) FOR SHARE OF u, r`,
			realmID, session.UserID, session.AMR).Scan(&userID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return authentity.ErrInvalidCredentials
			}
			return err
		}
		if verifiedHash != "" {
			if err := lockVerifiedPassword(ctx, tx, realmID, session.UserID, verifiedHash, rehash); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO user_sessions (
				id, realm_id, user_id, session_token_hash, csrf_token_hash,
				auth_time, amr, acr, user_agent_hash, expires_at, idle_expires_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		`, session.ID, realmID, session.UserID, session.SessionTokenHash, session.CSRFTokenHash,
			session.AuthTime, session.AMR, session.ACR, session.UserAgentHash, session.ExpiresAt, session.IdleExpiresAt)
		if err != nil {
			return fmt.Errorf("insert user session: %w", err)
		}
		return nil
	})
}

func lockVerifiedPassword(ctx context.Context, tx pgx.Tx, realmID, userID uuid.UUID, verifiedHash, newHash string) error {
	var currentHash string
	err := tx.QueryRow(ctx, `
		SELECT secret_data FROM user_credentials
		WHERE realm_id = $1 AND user_id = $2 AND type = 'password' FOR UPDATE`, realmID, userID).Scan(&currentHash)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && currentHash != verifiedHash {
		return authentity.ErrInvalidCredentials
	}
	if err != nil || newHash == "" {
		return err
	}
	_, err = tx.Exec(ctx, `
		UPDATE user_credentials SET secret_data = $1, updated_at = NOW()
		WHERE realm_id = $2 AND user_id = $3 AND type = 'password'`, newHash, realmID, userID)
	return err
}

func (r *AuthRepository) GetSessionByTokenHash(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (authentity.Session, identityentity.User, error) {
	var s authentity.Session
	var u identityentity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var rawAttrs []byte
		var avatarSHA, avatarPublicToken *string
		err := tx.QueryRow(ctx, `
			SELECT s.id, s.realm_id, s.user_id, s.session_token_hash, s.csrf_token_hash,
			       s.auth_time, s.amr, s.acr, s.user_agent_hash, s.expires_at, s.idle_expires_at,
			       s.revoked_at, s.created_at,
			       u.id, u.realm_id, u.enabled, u.locked_until, u.attributes, u.schema_version, u.version, u.created_at, u.updated_at, u.email_verified_at, u.avatar_sha256, u.avatar_public_token
			FROM user_sessions s
			JOIN users u ON u.realm_id = s.realm_id AND u.id = s.user_id
			WHERE s.realm_id = $1 AND s.session_token_hash = $2
		`, realmID, tokenHash).Scan(
			&s.ID, &s.RealmID, &s.UserID, &s.SessionTokenHash, &s.CSRFTokenHash,
			&s.AuthTime, &s.AMR, &s.ACR, &s.UserAgentHash, &s.ExpiresAt, &s.IdleExpiresAt,
			&s.RevokedAt, &s.CreatedAt,
			&u.ID, &u.RealmID, &u.Enabled, &u.LockedUntil, &rawAttrs, &u.SchemaVersion, &u.Version, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerifiedAt, &avatarSHA, &avatarPublicToken,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return authentity.ErrSessionInvalid
			}
			return fmt.Errorf("get user session: %w", err)
		}
		u.Avatar = avatarRef(avatarSHA, avatarPublicToken)
		return json.Unmarshal(rawAttrs, &u.Attributes)
	})
	return s, u, err
}

func (r *AuthRepository) TouchSession(ctx context.Context, realmID, sessionID uuid.UUID, newIdleExpiry time.Time) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE user_sessions SET idle_expires_at = $1
			WHERE realm_id = $2 AND id = $3 AND revoked_at IS NULL
		`, newIdleExpiry, realmID, sessionID)
		return err
	})
}

func (r *AuthRepository) ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]authentity.Session, error) {
	var out []authentity.Session
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, user_id, auth_time, amr, acr, expires_at, idle_expires_at, revoked_at, created_at
			FROM user_sessions
			WHERE realm_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > NOW()
			ORDER BY created_at DESC
		`, realmID, userID)
		if err != nil {
			return fmt.Errorf("list user sessions: %w", err)
		}
		defer rows.Close()
		out = make([]authentity.Session, 0)
		for rows.Next() {
			var s authentity.Session
			if err := rows.Scan(&s.ID, &s.RealmID, &s.UserID, &s.AuthTime, &s.AMR, &s.ACR, &s.ExpiresAt, &s.IdleExpiresAt, &s.RevokedAt, &s.CreatedAt); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

func (r *AuthRepository) RevokeSession(ctx context.Context, realmID, sessionID, userID uuid.UUID) ([]authentity.LogoutTarget, error) {
	var targets []authentity.LogoutTarget
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		revoked, t, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{UserID: userID, SessionIDs: []uuid.UUID{sessionID}})
		if err != nil {
			return err
		}
		if len(revoked) == 0 {
			return authentity.ErrSessionInvalid
		}
		targets = t
		return nil
	})
	return targets, err
}

func (r *AuthRepository) ChangePassword(ctx context.Context, realmID, userID, keepSessionID uuid.UUID, verifiedHash, newHash string) ([]authentity.LogoutTarget, error) {
	var targets []authentity.LogoutTarget
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, _, err := lockUserTx(ctx, tx, realmID, userID); err != nil {
			if errors.Is(err, identityentity.ErrUserNotFound) {
				return authentity.ErrInvalidCredentials
			}
			return err
		}
		if err := lockVerifiedPassword(ctx, tx, realmID, userID, verifiedHash, newHash); err != nil {
			return err
		}
		// Whoever knew the old password may have requested it.
		if _, err := cancelPendingEmailChangeTx(ctx, tx, realmID, userID, authentity.EmailChangeCancelledByPasswordChange); err != nil {
			return err
		}
		// A reset link issued before the change would otherwise overwrite the new password.
		if _, err := tx.Exec(ctx, `
			UPDATE action_tokens SET consumed_at = clock_timestamp()
			WHERE realm_id = $1 AND user_id = $2 AND purpose = $3 AND consumed_at IS NULL`,
			realmID, userID, authentity.PurposePasswordReset); err != nil {
			return fmt.Errorf("retire password reset tokens: %w", err)
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `
			SELECT id FROM user_sessions WHERE realm_id = $1 AND user_id = $2 AND id = $3
			  AND revoked_at IS NULL AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp()
			FOR UPDATE`, realmID, userID, keepSessionID).Scan(&id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return authentity.ErrSessionInvalid
			}
			return err
		}
		_, t, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{UserID: userID, ExceptID: &keepSessionID})
		if err != nil {
			return err
		}
		targets = t
		return nil
	})
	return targets, err
}

func (r *AuthRepository) RevokeAllUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]authentity.LogoutTarget, error) {
	var targets []authentity.LogoutTarget
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, _, err := lockUserTx(ctx, tx, realmID, userID); err != nil {
			if errors.Is(err, identityentity.ErrUserNotFound) {
				return nil
			}
			return err
		}
		if _, err := cancelPendingEmailChangeTx(ctx, tx, realmID, userID, authentity.EmailChangeCancelledBySessionsRevoked); err != nil {
			return err
		}
		_, t, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{UserID: userID})
		if err != nil {
			return err
		}
		targets = t
		return nil
	})
	return targets, err
}

func (r *AuthRepository) DeleteUserAccount(ctx context.Context, realmID, userID, sessionID uuid.UUID, verifiedHash string) ([]authentity.LogoutTarget, error) {
	var targets []authentity.LogoutTarget
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, _, err := lockUserTx(ctx, tx, realmID, userID); err != nil {
			if errors.Is(err, identityentity.ErrUserNotFound) {
				return authentity.ErrInvalidCredentials
			}
			return err
		}
		if err := lockVerifiedPassword(ctx, tx, realmID, userID, verifiedHash, ""); err != nil {
			return err
		}
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `
			SELECT id FROM user_sessions WHERE realm_id = $1 AND user_id = $2 AND id = $3
			  AND revoked_at IS NULL AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp()
			FOR UPDATE`, realmID, userID, sessionID).Scan(&id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return authentity.ErrSessionInvalid
			}
			return err
		}
		_, t, err := revokeSessionsTx(ctx, tx, realmID, authentity.SessionScope{UserID: userID})
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM users WHERE realm_id = $1 AND id = $2`, realmID, userID)
		if err != nil {
			return fmt.Errorf("delete user account: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return identityentity.ErrUserNotFound
		}
		targets = t
		return nil
	})
	return targets, err
}
