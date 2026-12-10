package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

const globalAdminLifecycleLockID int64 = 0x4944454E5441444D

var _ outbound.AdminRepository = (*AdminRepository)(nil)

// AdminRepository implements outbound.AdminRepository over PostgreSQL 19.
type AdminRepository struct {
	pool *pgxpool.Pool
}

// NewAdminRepository creates a PostgreSQL-backed admin repository.
func NewAdminRepository(pool *pgxpool.Pool) *AdminRepository {
	return &AdminRepository{pool: pool}
}

func (r *AdminRepository) HasAnyGlobalAdmin(ctx context.Context) (bool, error) {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM administrators WHERE is_global_admin = TRUE)`).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check global admin existence: %w", err)
	}
	return exists, nil
}

func (r *AdminRepository) CreateInitialGlobalAdmin(ctx context.Context, admin adminentity.Administrator) (adminentity.Administrator, error) {
	var created adminentity.Administrator
	err := database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, globalAdminLifecycleLockID); err != nil {
			return fmt.Errorf("lock global administrator lifecycle: %w", err)
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM administrators WHERE is_global_admin)`).Scan(&exists); err != nil {
			return fmt.Errorf("check global admin existence: %w", err)
		}
		if exists {
			return adminentity.ErrBootstrapAlreadyDone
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
				return adminentity.ErrAdminAlreadyExists
			}
			return fmt.Errorf("insert administrator: %w", err)
		}
		return nil
	})
	if err != nil {
		return adminentity.Administrator{}, err
	}
	return created, nil
}

func (r *AdminRepository) GetByEmail(ctx context.Context, email string) (adminentity.Administrator, error) {
	return scanAdmin(r.pool.QueryRow(ctx, `
		SELECT `+adminColumns+`
		FROM administrators WHERE email = $1
	`, email))
}

func (r *AdminRepository) GetByID(ctx context.Context, id uuid.UUID) (adminentity.Administrator, error) {
	return scanAdmin(r.pool.QueryRow(ctx, `
		SELECT `+adminColumns+`
		FROM administrators WHERE id = $1
	`, id))
}

func (r *AdminRepository) ListRealmMemberships(ctx context.Context, adminID uuid.UUID) ([]uuid.UUID, error) {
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

func (r *AdminRepository) AssignRealmAdmin(ctx context.Context, adminID, realmID uuid.UUID) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO administrator_memberships (administrator_id, realm_id, role)
			VALUES ($1, $2, 'realm_admin')
			ON CONFLICT (administrator_id, realm_id) DO NOTHING
		`, adminID, realmID); err != nil {
			return fmt.Errorf("assign realm admin: %w", err)
		}
		return nil
	})
}

func (r *AdminRepository) DisableOrDemoteAdmin(ctx context.Context, targetID uuid.UUID, disable, demoteGlobal bool) (adminentity.Administrator, error) {
	var updated adminentity.Administrator
	err := database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, globalAdminLifecycleLockID); err != nil {
			return fmt.Errorf("lock global administrator lifecycle: %w", err)
		}
		target, err := scanAdmin(tx.QueryRow(ctx, `
			SELECT `+adminColumns+`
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
				return adminentity.ErrLastGlobalAdmin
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
		return nil
	})
	if err != nil {
		return adminentity.Administrator{}, err
	}
	return updated, nil
}

func (r *AdminRepository) CreateSession(ctx context.Context, session adminentity.Session) error {
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO admin_sessions (id, administrator_id, token_hash, csrf_token_hash, mfa_verified_at, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, session.ID, session.AdministratorID, session.TokenHash, session.CSRFTokenHash, session.MFAVerifiedAt, session.ExpiresAt, session.IdleExpiresAt)
		if err != nil {
			return fmt.Errorf("insert admin session: %w", err)
		}
		return nil
	})
}

func (r *AdminRepository) GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (adminentity.Session, adminentity.Administrator, []uuid.UUID, error) {
	var sess adminentity.Session
	var adm adminentity.Administrator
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
			return adminentity.Session{}, adminentity.Administrator{}, nil, adminentity.ErrSessionNotFound
		}
		return adminentity.Session{}, adminentity.Administrator{}, nil, fmt.Errorf("get admin session: %w", err)
	}

	realmIDs, err := r.ListRealmMemberships(ctx, adm.ID)
	if err != nil {
		return adminentity.Session{}, adminentity.Administrator{}, nil, err
	}
	return sess, adm, realmIDs, nil
}

func (r *AdminRepository) TouchSession(ctx context.Context, sessionID uuid.UUID, newIdleExpiry time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE admin_sessions SET idle_expires_at = $1 WHERE id = $2 AND revoked_at IS NULL
	`, newIdleExpiry, sessionID)
	return err
}

func (r *AdminRepository) RevokeSession(ctx context.Context, sessionID uuid.UUID) error {
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE admin_sessions SET revoked_at = NOW() WHERE id = $1`, sessionID)
		return err
	})
}

// adminColumns is the column list scanAdmin reads, in order.
const adminColumns = `id, email, password_hash, totp_secret_enc, totp_pending_secret_enc, totp_last_timestep,
	mfa_enabled, is_global_admin, enabled, version, created_at, updated_at`

func scanAdmin(row pgx.Row) (adminentity.Administrator, error) {
	var adm adminentity.Administrator
	err := row.Scan(
		&adm.ID, &adm.Email, &adm.PasswordHash, &adm.TOTPSecretEnc, &adm.TOTPPendingEnc, &adm.TOTPLastTimestep,
		&adm.MFAEnabled, &adm.IsGlobalAdmin, &adm.Enabled, &adm.Version, &adm.CreatedAt, &adm.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return adminentity.Administrator{}, adminentity.ErrAdminNotFound
		}
		return adminentity.Administrator{}, fmt.Errorf("scan administrator: %w", err)
	}
	return adm, nil
}

func (r *AdminRepository) SavePendingTOTP(ctx context.Context, adminID uuid.UUID, secretEnc []byte) error {
	return r.execOne(ctx, adminentity.ErrAdminNotFound, `
		UPDATE administrators SET totp_pending_secret_enc = $2, updated_at = NOW() WHERE id = $1`, adminID, secretEnc)
}

func (r *AdminRepository) ActivateTOTP(ctx context.Context, adminID, sessionID uuid.UUID, confirmedEnc []byte, step int64) error {
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		// Matching the confirmed bytes means an enrollment restarted meanwhile is never activated by a
		// code from the older secret.
		tag, err := tx.Exec(ctx, `
			UPDATE administrators
			SET totp_secret_enc = totp_pending_secret_enc, totp_pending_secret_enc = NULL, mfa_enabled = TRUE,
			    totp_last_timestep = $3, version = version + 1, updated_at = NOW()
			WHERE id = $1 AND totp_pending_secret_enc = $2`, adminID, confirmedEnc, step)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return adminentity.ErrMFANotPending
		}
		// The confirming session just proved the new factor; no other session did.
		if _, err := tx.Exec(ctx, `
			UPDATE admin_sessions SET mfa_verified_at = NOW()
			WHERE id = $1 AND administrator_id = $2 AND revoked_at IS NULL`, sessionID, adminID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE admin_sessions SET revoked_at = NOW()
			WHERE administrator_id = $1 AND id <> $2 AND revoked_at IS NULL`, adminID, sessionID)
		return err
	})
}

func (r *AdminRepository) DisableTOTP(ctx context.Context, adminID uuid.UUID) error {
	return r.execOne(ctx, adminentity.ErrAdminNotFound, `
		UPDATE administrators
		SET totp_secret_enc = NULL, totp_pending_secret_enc = NULL, mfa_enabled = FALSE, totp_last_timestep = 0,
		    version = version + 1, updated_at = NOW()
		WHERE id = $1`, adminID)
}

func (r *AdminRepository) ConsumeTOTPStep(ctx context.Context, adminID uuid.UUID, step int64) error {
	// One conditional UPDATE: two concurrent sign-ins with the same code cannot both succeed.
	return r.execOne(ctx, adminentity.ErrMFACodeReused, `
		UPDATE administrators SET totp_last_timestep = $2 WHERE id = $1 AND totp_last_timestep < $2`, adminID, step)
}

// execOne runs a statement inside the global audit scope and maps "no row changed" to notFound.
func (r *AdminRepository) execOne(ctx context.Context, notFound error, sql string, args ...any) error {
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return notFound
		}
		return nil
	})
}
