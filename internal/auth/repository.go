package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// Repository defines realm-isolated persistence for user credentials and SSO sessions.
type Repository interface {
	GetPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (string, error)
	UpdatePasswordCredential(ctx context.Context, realmID, userID uuid.UUID, newHash string) error
	CreateSession(ctx context.Context, realmID uuid.UUID, session Session, auditEvent audit.Event) error
	GetSessionByTokenHash(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (Session, identity.User, error)
	TouchSession(ctx context.Context, realmID, sessionID uuid.UUID, newIdleExpiry time.Time) error
	ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]Session, error)
	RevokeSession(ctx context.Context, realmID, sessionID, userID uuid.UUID, auditEvent audit.Event) error
	RevokeOtherUserSessions(ctx context.Context, realmID, userID, keepSessionID uuid.UUID, auditEvent audit.Event) error
	RevokeAllUserSessions(ctx context.Context, realmID, userID uuid.UUID, auditEvent audit.Event) error
}

// PostgresRepository implements Repository over PostgreSQL 19 within WithinRealmTx.
type PostgresRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresRepository creates a PostgreSQL-backed auth repository.
func NewPostgresRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresRepository {
	return &PostgresRepository{pool: pool, auditSvc: auditSvc}
}

// GetPasswordCredential retrieves the PHC Argon2id hash for userID within realmID.
func (r *PostgresRepository) GetPasswordCredential(ctx context.Context, realmID, userID uuid.UUID) (string, error) {
	var secretData string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT secret_data
			FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'password'
		`, realmID, userID).Scan(&secretData)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCredentials
		}
		return err
	})
	return secretData, err
}

// UpdatePasswordCredential upserts the user's password credential inside WithinRealmTx.
func (r *PostgresRepository) UpdatePasswordCredential(ctx context.Context, realmID, userID uuid.UUID, newHash string) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO user_credentials (realm_id, user_id, type, secret_data)
			VALUES ($1, $2, 'password', $3)
			ON CONFLICT (realm_id, user_id, type)
			DO UPDATE SET secret_data = EXCLUDED.secret_data, updated_at = NOW()
		`, realmID, userID, newHash)
		return err
	})
}

// CreateSession persists a new SSO user session and audit event atomically.
func (r *PostgresRepository) CreateSession(ctx context.Context, realmID uuid.UUID, session Session, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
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
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = session.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// GetSessionByTokenHash resolves a user session and its user strictly within realmID.
func (r *PostgresRepository) GetSessionByTokenHash(ctx context.Context, realmID uuid.UUID, tokenHash []byte) (Session, identity.User, error) {
	var s Session
	var u identity.User
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var rawAttrs []byte
		err := tx.QueryRow(ctx, `
			SELECT s.id, s.realm_id, s.user_id, s.session_token_hash, s.csrf_token_hash,
			       s.auth_time, s.amr, s.acr, s.user_agent_hash, s.expires_at, s.idle_expires_at,
			       s.revoked_at, s.created_at,
			       u.id, u.realm_id, u.enabled, u.locked_until, u.attributes, u.schema_version, u.version, u.created_at, u.updated_at
			FROM user_sessions s
			JOIN users u ON u.realm_id = s.realm_id AND u.id = s.user_id
			WHERE s.realm_id = $1 AND s.session_token_hash = $2
		`, realmID, tokenHash).Scan(
			&s.ID, &s.RealmID, &s.UserID, &s.SessionTokenHash, &s.CSRFTokenHash,
			&s.AuthTime, &s.AMR, &s.ACR, &s.UserAgentHash, &s.ExpiresAt, &s.IdleExpiresAt,
			&s.RevokedAt, &s.CreatedAt,
			&u.ID, &u.RealmID, &u.Enabled, &u.LockedUntil, &rawAttrs, &u.SchemaVersion, &u.Version, &u.CreatedAt, &u.UpdatedAt,
		)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSessionInvalid
			}
			return fmt.Errorf("get user session: %w", err)
		}
		return json.Unmarshal(rawAttrs, &u.Attributes)
	})
	return s, u, err
}

// TouchSession extends the idle expiration window of an active session.
func (r *PostgresRepository) TouchSession(ctx context.Context, realmID, sessionID uuid.UUID, newIdleExpiry time.Time) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE user_sessions SET idle_expires_at = $1
			WHERE realm_id = $2 AND id = $3 AND revoked_at IS NULL
		`, newIdleExpiry, realmID, sessionID)
		return err
	})
}

// ListUserSessions returns active sessions belonging to userID within realmID.
func (r *PostgresRepository) ListUserSessions(ctx context.Context, realmID, userID uuid.UUID) ([]Session, error) {
	var out []Session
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
		out = make([]Session, 0)
		for rows.Next() {
			var s Session
			if err := rows.Scan(&s.ID, &s.RealmID, &s.UserID, &s.AuthTime, &s.AMR, &s.ACR, &s.ExpiresAt, &s.IdleExpiresAt, &s.RevokedAt, &s.CreatedAt); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeSession revokes a specific user session owned by userID in realmID.
func (r *PostgresRepository) RevokeSession(ctx context.Context, realmID, sessionID, userID uuid.UUID, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE user_sessions SET revoked_at = NOW()
			WHERE realm_id = $1 AND id = $2 AND user_id = $3 AND revoked_at IS NULL
		`, realmID, sessionID, userID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSessionInvalid
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = sessionID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// RevokeOtherUserSessions revokes all active sessions for userID except keepSessionID.
func (r *PostgresRepository) RevokeOtherUserSessions(ctx context.Context, realmID, userID, keepSessionID uuid.UUID, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE user_sessions SET revoked_at = NOW()
			WHERE realm_id = $1 AND user_id = $2 AND id <> $3 AND revoked_at IS NULL
		`, realmID, userID, keepSessionID); err != nil {
			return err
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// RevokeAllUserSessions revokes every active session for userID in realmID.
func (r *PostgresRepository) RevokeAllUserSessions(ctx context.Context, realmID, userID uuid.UUID, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE user_sessions SET revoked_at = NOW()
			WHERE realm_id = $1 AND user_id = $2 AND revoked_at IS NULL
		`, realmID, userID); err != nil {
			return err
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}
