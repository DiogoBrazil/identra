package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// Repository defines persistence for the separated administrative domain.
type Repository interface {
	HasAnyGlobalAdmin(ctx context.Context) (bool, error)
	CreateInitialGlobalAdmin(ctx context.Context, admin Administrator, auditEvent audit.Event) (Administrator, error)
	GetByEmail(ctx context.Context, email string) (Administrator, error)
	GetByID(ctx context.Context, id uuid.UUID) (Administrator, error)
	ListRealmMemberships(ctx context.Context, adminID uuid.UUID) ([]uuid.UUID, error)
	AssignRealmAdmin(ctx context.Context, adminID, realmID uuid.UUID, auditEvent audit.Event) error
	DisableOrDemoteAdmin(ctx context.Context, targetID uuid.UUID, disable, demoteGlobal bool, auditEvent audit.Event) (Administrator, error)
	CreateSession(ctx context.Context, session AdminSession, auditEvent audit.Event) error
	GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (AdminSession, Administrator, []uuid.UUID, error)
	TouchSession(ctx context.Context, sessionID uuid.UUID, newIdleExpiry time.Time) error
	RevokeSession(ctx context.Context, sessionID uuid.UUID, auditEvent audit.Event) error
}

const globalAdminLifecycleLockID int64 = 0x4944454E5441444D

// PostgresRepository implements Repository over PostgreSQL 19.
type PostgresRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresRepository creates a PostgreSQL-backed admin repository.
func NewPostgresRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresRepository {
	return &PostgresRepository{pool: pool, auditSvc: auditSvc}
}

// HasAnyGlobalAdmin checks whether at least one global administrator exists.
func (r *PostgresRepository) HasAnyGlobalAdmin(ctx context.Context) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM administrators WHERE is_global_admin = TRUE)`).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check global admin existence: %w", err)
	}
	return exists, nil
}

// CreateInitialGlobalAdmin serializes bootstrap and commits the administrator and event together.
func (r *PostgresRepository) CreateInitialGlobalAdmin(ctx context.Context, admin Administrator, auditEvent audit.Event) (Administrator, error) {
	var created Administrator
	err := database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, globalAdminLifecycleLockID); err != nil {
			return fmt.Errorf("lock global administrator lifecycle: %w", err)
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM administrators WHERE is_global_admin)`).Scan(&exists); err != nil {
			return fmt.Errorf("check global admin existence: %w", err)
		}
		if exists {
			return ErrBootstrapAlreadyDone
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO administrators (id, email, password_hash, totp_secret_enc, mfa_enabled, is_global_admin, enabled)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id, email, password_hash, totp_secret_enc, mfa_enabled, is_global_admin, enabled, version, created_at, updated_at
		`, admin.ID, admin.Email, admin.PasswordHash, admin.TOTPSecretEnc, admin.MFAEnabled, admin.IsGlobalAdmin, admin.Enabled).Scan(
			&created.ID, &created.Email, &created.PasswordHash, &created.TOTPSecretEnc,
			&created.MFAEnabled, &created.IsGlobalAdmin, &created.Enabled, &created.Version, &created.CreatedAt, &created.UpdatedAt,
		)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrAdminAlreadyExists
			}
			return fmt.Errorf("insert administrator: %w", err)
		}
		if r.auditSvc != nil {
			auditEvent.ResourceID = created.ID.String()
			if err := r.auditSvc.RecordTx(ctx, tx, auditEvent); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Administrator{}, err
	}
	return created, nil
}

// GetByEmail loads an administrator by normalized email.
func (r *PostgresRepository) GetByEmail(ctx context.Context, email string) (Administrator, error) {
	return scanAdmin(r.pool.QueryRow(ctx, `
		SELECT id, email, password_hash, totp_secret_enc, mfa_enabled, is_global_admin, enabled, version, created_at, updated_at
		FROM administrators WHERE email = $1
	`, email))
}

// GetByID loads an administrator by UUID.
func (r *PostgresRepository) GetByID(ctx context.Context, id uuid.UUID) (Administrator, error) {
	return scanAdmin(r.pool.QueryRow(ctx, `
		SELECT id, email, password_hash, totp_secret_enc, mfa_enabled, is_global_admin, enabled, version, created_at, updated_at
		FROM administrators WHERE id = $1
	`, id))
}

// ListRealmMemberships returns realm IDs managed by adminID.
func (r *PostgresRepository) ListRealmMemberships(ctx context.Context, adminID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := r.pool.Query(ctx, `SELECT realm_id FROM administrator_memberships WHERE administrator_id = $1`, adminID)
	if err != nil {
		return nil, fmt.Errorf("list memberships: %w", err)
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// AssignRealmAdmin grants realm_admin membership on realmID to adminID.
func (r *PostgresRepository) AssignRealmAdmin(ctx context.Context, adminID, realmID uuid.UUID, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO administrator_memberships (administrator_id, realm_id, role)
			VALUES ($1, $2, 'realm_admin')
			ON CONFLICT (administrator_id, realm_id) DO NOTHING
		`, adminID, realmID); err != nil {
			return fmt.Errorf("assign realm admin: %w", err)
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = adminID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// DisableOrDemoteAdmin atomically locks active global admins to prevent removing the last global admin.
func (r *PostgresRepository) DisableOrDemoteAdmin(ctx context.Context, targetID uuid.UUID, disable, demoteGlobal bool, auditEvent audit.Event) (Administrator, error) {
	var updated Administrator
	err := database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, globalAdminLifecycleLockID); err != nil {
			return fmt.Errorf("lock global administrator lifecycle: %w", err)
		}
		target, err := scanAdmin(tx.QueryRow(ctx, `
			SELECT id, email, password_hash, totp_secret_enc, mfa_enabled, is_global_admin, enabled, version, created_at, updated_at
			FROM administrators WHERE id = $1 FOR UPDATE
		`, targetID))
		if err != nil {
			return err
		}

		if target.IsGlobalAdmin && target.Enabled && (disable || demoteGlobal) {
			count := 0
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM administrators WHERE is_global_admin AND enabled`).Scan(&count); err != nil {
				return fmt.Errorf("count active global administrators: %w", err)
			}
			if count <= 1 {
				return ErrLastGlobalAdmin
			}
		}

		newEnabled := target.Enabled
		if disable {
			newEnabled = false
		}
		newGlobal := target.IsGlobalAdmin
		if demoteGlobal {
			newGlobal = false
		}

		err = tx.QueryRow(ctx, `
			UPDATE administrators
			SET enabled = $1, is_global_admin = $2, version = version + 1, updated_at = NOW()
			WHERE id = $3
			RETURNING id, email, password_hash, totp_secret_enc, mfa_enabled, is_global_admin, enabled, version, created_at, updated_at
		`, newEnabled, newGlobal, targetID).Scan(
			&updated.ID, &updated.Email, &updated.PasswordHash, &updated.TOTPSecretEnc,
			&updated.MFAEnabled, &updated.IsGlobalAdmin, &updated.Enabled, &updated.Version, &updated.CreatedAt, &updated.UpdatedAt,
		)
		if err != nil {
			return fmt.Errorf("update administrator: %w", err)
		}

		if disable {
			if _, err := tx.Exec(ctx, `UPDATE admin_sessions SET revoked_at = NOW() WHERE administrator_id = $1 AND revoked_at IS NULL`, targetID); err != nil {
				return fmt.Errorf("revoke disabled administrator sessions: %w", err)
			}
		}

		if r.auditSvc != nil {
			auditEvent.ResourceID = targetID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	if err != nil {
		return Administrator{}, err
	}
	return updated, nil
}

// CreateSession stores a new admin session and records an audit event.
func (r *PostgresRepository) CreateSession(ctx context.Context, session AdminSession, auditEvent audit.Event) error {
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO admin_sessions (id, administrator_id, token_hash, csrf_token_hash, mfa_verified_at, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, session.ID, session.AdministratorID, session.TokenHash, session.CSRFTokenHash, session.MFAVerifiedAt, session.ExpiresAt, session.IdleExpiresAt)
		if err != nil {
			return fmt.Errorf("insert admin session: %w", err)
		}
		if r.auditSvc != nil {
			auditEvent.ResourceID = session.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// GetSessionByTokenHash resolves an active session, its administrator, and realm memberships.
func (r *PostgresRepository) GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (AdminSession, Administrator, []uuid.UUID, error) {
	var sess AdminSession
	var adm Administrator
	err := r.pool.QueryRow(ctx, `
		SELECT s.id, s.administrator_id, s.token_hash, s.csrf_token_hash, s.mfa_verified_at,
		       s.expires_at, s.idle_expires_at, s.revoked_at, s.created_at,
		       a.id, a.email, a.password_hash, a.totp_secret_enc, a.mfa_enabled, a.is_global_admin,
		       a.enabled, a.version, a.created_at, a.updated_at
		FROM admin_sessions s
		JOIN administrators a ON a.id = s.administrator_id
		WHERE s.token_hash = $1
	`, tokenHash).Scan(
		&sess.ID, &sess.AdministratorID, &sess.TokenHash, &sess.CSRFTokenHash, &sess.MFAVerifiedAt,
		&sess.ExpiresAt, &sess.IdleExpiresAt, &sess.RevokedAt, &sess.CreatedAt,
		&adm.ID, &adm.Email, &adm.PasswordHash, &adm.TOTPSecretEnc, &adm.MFAEnabled, &adm.IsGlobalAdmin,
		&adm.Enabled, &adm.Version, &adm.CreatedAt, &adm.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AdminSession{}, Administrator{}, nil, ErrSessionNotFound
		}
		return AdminSession{}, Administrator{}, nil, fmt.Errorf("get admin session: %w", err)
	}

	realmIDs, err := r.ListRealmMemberships(ctx, adm.ID)
	if err != nil {
		return AdminSession{}, Administrator{}, nil, err
	}
	return sess, adm, realmIDs, nil
}

// TouchSession extends the idle expiration window of an active session.
func (r *PostgresRepository) TouchSession(ctx context.Context, sessionID uuid.UUID, newIdleExpiry time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE admin_sessions SET idle_expires_at = $1 WHERE id = $2 AND revoked_at IS NULL
	`, newIdleExpiry, sessionID)
	return err
}

// RevokeSession marks an admin session revoked and records an audit event.
func (r *PostgresRepository) RevokeSession(ctx context.Context, sessionID uuid.UUID, auditEvent audit.Event) error {
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE admin_sessions SET revoked_at = NOW() WHERE id = $1`, sessionID); err != nil {
			return err
		}
		if r.auditSvc != nil {
			auditEvent.ResourceID = sessionID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

func scanAdmin(row pgx.Row) (Administrator, error) {
	var adm Administrator
	err := row.Scan(
		&adm.ID, &adm.Email, &adm.PasswordHash, &adm.TOTPSecretEnc,
		&adm.MFAEnabled, &adm.IsGlobalAdmin, &adm.Enabled, &adm.Version, &adm.CreatedAt, &adm.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Administrator{}, ErrAdminNotFound
		}
		return Administrator{}, fmt.Errorf("scan administrator: %w", err)
	}
	return adm, nil
}
