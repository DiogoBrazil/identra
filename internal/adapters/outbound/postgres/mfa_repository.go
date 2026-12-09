package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.MFARepository = (*MFARepository)(nil)

// MFARepository implements outbound.MFARepository over PostgreSQL 19 within WithinRealmTx.
type MFARepository struct {
	pool *pgxpool.Pool
}

// NewMFARepository creates a PostgreSQL-backed MFA repository.
func NewMFARepository(pool *pgxpool.Pool) *MFARepository {
	return &MFARepository{pool: pool}
}

func (r *MFARepository) SavePendingTOTP(ctx context.Context, realmID, userID uuid.UUID, secretEncB64 string) error {
	metaBytes, _ := json.Marshal(authentity.TOTPMetadata{Enabled: false, LastTimestep: 0})
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO user_credentials (realm_id, user_id, type, secret_data, metadata)
			VALUES ($1, $2, 'totp', $3, $4)
			ON CONFLICT (realm_id, user_id, type)
			DO UPDATE SET secret_data = EXCLUDED.secret_data, metadata = EXCLUDED.metadata, updated_at = NOW()
		`, realmID, userID, secretEncB64, metaBytes)
		return err
	})
}

func (r *MFARepository) GetTOTPForUpdate(ctx context.Context, realmID, userID uuid.UUID, fn func(secretEncB64 string, meta authentity.TOTPMetadata) (*authentity.TOTPMetadata, error)) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var secretB64 string
		var rawMeta []byte
		err := tx.QueryRow(ctx, `
			SELECT secret_data, metadata
			FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
			FOR UPDATE
		`, realmID, userID).Scan(&secretB64, &rawMeta)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return authentity.ErrMFANotConfigured
			}
			return err
		}
		var meta authentity.TOTPMetadata
		_ = json.Unmarshal(rawMeta, &meta)
		nextMeta, err := fn(secretB64, meta)
		if err != nil {
			return err
		}
		if nextMeta != nil {
			b, err := json.Marshal(*nextMeta)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				UPDATE user_credentials SET metadata = $1, updated_at = NOW()
				WHERE realm_id = $2 AND user_id = $3 AND type = 'totp'
			`, b, realmID, userID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *MFARepository) ActivateTOTPAndSaveRecoveryCodes(ctx context.Context, realmID, userID uuid.UUID, meta authentity.TOTPMetadata, codeHashes []string) error {
	metaBytes, _ := json.Marshal(meta)
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE user_credentials SET metadata = $1, updated_at = NOW()
			WHERE realm_id = $2 AND user_id = $3 AND type = 'totp'
		`, metaBytes, realmID, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE realm_id = $1 AND user_id = $2`, realmID, userID); err != nil {
			return err
		}
		for _, h := range codeHashes {
			if _, err := tx.Exec(ctx, `
				INSERT INTO mfa_recovery_codes (realm_id, user_id, code_hash)
				VALUES ($1, $2, $3)
			`, realmID, userID, h); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *MFARepository) ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, codeHash string) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE mfa_recovery_codes
			SET used_at = NOW()
			WHERE id = (
				SELECT id FROM mfa_recovery_codes
				WHERE realm_id = $1 AND user_id = $2 AND code_hash = $3 AND used_at IS NULL
				LIMIT 1
				FOR UPDATE
			)
			RETURNING id
		`, realmID, userID, codeHash).Scan(&id)
		if err != nil {
			return authentity.ErrInvalidRecovery
		}
		return nil
	})
}

func (r *MFARepository) GetTOTPStatus(ctx context.Context, realmID, userID uuid.UUID) (authentity.TOTPStatus, error) {
	var st authentity.TOTPStatus
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var rawMeta []byte
		err := tx.QueryRow(ctx, `
			SELECT metadata FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
		`, realmID, userID).Scan(&rawMeta)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var meta authentity.TOTPMetadata
		_ = json.Unmarshal(rawMeta, &meta)
		st.Enabled = meta.Enabled
		st.Pending = !meta.Enabled
		if st.Enabled {
			_ = tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM mfa_recovery_codes
				WHERE realm_id = $1 AND user_id = $2 AND used_at IS NULL
			`, realmID, userID).Scan(&st.RemainingRecoveryCodes)
		}
		return nil
	})
	return st, err
}

func (r *MFARepository) GetPendingTOTPSecret(ctx context.Context, realmID, userID uuid.UUID) (string, error) {
	var secret string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var rawMeta []byte
		err := tx.QueryRow(ctx, `
			SELECT secret_data, metadata FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
		`, realmID, userID).Scan(&secret, &rawMeta)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return authentity.ErrMFANotConfigured
			}
			return err
		}
		var meta authentity.TOTPMetadata
		_ = json.Unmarshal(rawMeta, &meta)
		if meta.Enabled {
			return authentity.ErrMFANotConfigured
		}
		return nil
	})
	return secret, err
}

func (r *MFARepository) DisableTOTP(ctx context.Context, realmID, userID uuid.UUID) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			DELETE FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
		`, realmID, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			DELETE FROM mfa_recovery_codes
			WHERE realm_id = $1 AND user_id = $2
		`, realmID, userID)
		return err
	})
}
