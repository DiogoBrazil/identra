package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

const signingKeyPurpose = "realm_signing_key"

var (
	_ outbound.KeyStoreRepository = (*KeyStoreRepository)(nil)
	_ outbound.MasterKeyRotator   = (*KeyStoreRepository)(nil)
)

// KeyStoreRepository implements realm signing key persistence and offline master key rotation over PostgreSQL 19.
type KeyStoreRepository struct {
	pool *pgxpool.Pool
}

// NewKeyStoreRepository creates a PostgreSQL-backed realm key store repository.
func NewKeyStoreRepository(pool *pgxpool.Pool) *KeyStoreRepository {
	return &KeyStoreRepository{pool: pool}
}

func (r *KeyStoreRepository) ListRealmKeys(ctx context.Context, realmID uuid.UUID) ([]keyentity.RealmKeyMetadata, error) {
	var out []keyentity.RealmKeyMetadata
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, kid, algorithm, status, public_jwk, key_version, expires_at, created_at
			FROM signing_keys
			WHERE realm_id = $1
			ORDER BY created_at DESC
		`, realmID)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = make([]keyentity.RealmKeyMetadata, 0)
		for rows.Next() {
			var k keyentity.RealmKeyMetadata
			if err := rows.Scan(&k.ID, &k.RealmID, &k.KID, &k.Algorithm, &k.Status, &k.PublicJWK, &k.KeyVersion, &k.ExpiresAt, &k.CreatedAt); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

func (r *KeyStoreRepository) RotateRealmKey(
	ctx context.Context,
	realmID uuid.UUID,
	newKey keyentity.GeneratedSigningKey,
	mode keyentity.RotationMode,
	gracePeriod time.Duration,
) (keyentity.RealmKeyMetadata, error) {
	if mode != keyentity.RotationPeriodic && mode != keyentity.RotationEmergency {
		return keyentity.RealmKeyMetadata{}, errors.New("rotation mode must be periodic or emergency")
	}
	if mode == keyentity.RotationPeriodic && gracePeriod <= 0 {
		gracePeriod = 24 * time.Hour
	}

	var created keyentity.RealmKeyMetadata
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var lockedRealm uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM realms WHERE id = $1 FOR UPDATE`, realmID).Scan(&lockedRealm); err != nil {
			return fmt.Errorf("lock realm for signing key rotation: %w", err)
		}
		switch mode {
		case keyentity.RotationPeriodic:
			exp := time.Now().UTC().Add(gracePeriod)
			if _, err := tx.Exec(ctx, `
				UPDATE signing_keys
				SET status = 'verify_only', expires_at = $1
				WHERE realm_id = $2 AND status = 'active'
			`, exp, realmID); err != nil {
				return err
			}
		case keyentity.RotationEmergency:
			if _, err := tx.Exec(ctx, `
				UPDATE signing_keys
				SET status = 'revoked', expires_at = NOW()
				WHERE realm_id = $1 AND status IN ('active', 'verify_only')
			`, realmID); err != nil {
				return err
			}
		}

		err := tx.QueryRow(ctx, `
			INSERT INTO signing_keys (realm_id, kid, algorithm, status, public_jwk, private_key_enc)
			VALUES ($1, $2, $3, 'active', $4, $5)
			RETURNING id, realm_id, kid, algorithm, status, public_jwk, key_version, expires_at, created_at
		`, realmID, newKey.KID, newKey.Algorithm, newKey.PublicJWK, newKey.PrivateKeyEnc).Scan(
			&created.ID, &created.RealmID, &created.KID, &created.Algorithm, &created.Status,
			&created.PublicJWK, &created.KeyVersion, &created.ExpiresAt, &created.CreatedAt,
		)
		if err != nil {
			return fmt.Errorf("insert rotated signing key: %w", err)
		}
		return nil
	})
	return created, err
}

// RotateMasterKey re-encrypts all envelope-encrypted secrets across realms and administrators.
func (r *KeyStoreRepository) RotateMasterKey(ctx context.Context, oldCipher, newCipher outbound.EnvelopeCipher) error {
	if oldCipher == nil || newCipher == nil {
		return errors.New("both oldCipher and newCipher are required")
	}

	rows, err := r.pool.Query(ctx, `SELECT id FROM realms`)
	if err != nil {
		return fmt.Errorf("list realms for master key rotation: %w", err)
	}
	var realmIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		realmIDs = append(realmIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, rID := range realmIDs {
		err := database.WithinRealmTx(ctx, r.pool, rID, func(tx pgx.Tx) error {
			kRows, err := tx.Query(ctx, `SELECT id, private_key_enc FROM signing_keys WHERE realm_id = $1 FOR UPDATE`, rID)
			if err != nil {
				return err
			}
			type keyRow struct {
				id  uuid.UUID
				enc []byte
			}
			var keys []keyRow
			for kRows.Next() {
				var kr keyRow
				if err := kRows.Scan(&kr.id, &kr.enc); err != nil {
					kRows.Close()
					return err
				}
				keys = append(keys, kr)
			}
			kRows.Close()
			for _, kr := range keys {
				newEnc, err := oldCipher.Reencrypt(signingKeyPurpose, []byte("realm:"+rID.String()), kr.enc, newCipher)
				if err != nil {
					return fmt.Errorf("reencrypt signing key %s: %w", kr.id, err)
				}
				if _, err := tx.Exec(ctx, `UPDATE signing_keys SET private_key_enc = $1, key_version = key_version + 1 WHERE realm_id = $2 AND id = $3`, newEnc, rID, kr.id); err != nil {
					return err
				}
			}

			tRows, err := tx.Query(ctx, `SELECT id, user_id, secret_data FROM user_credentials WHERE realm_id = $1 AND type = 'totp' FOR UPDATE`, rID)
			if err != nil {
				return err
			}
			type totpRow struct {
				id     uuid.UUID
				userID uuid.UUID
				b64    string
			}
			var totps []totpRow
			for tRows.Next() {
				var tr totpRow
				if err := tRows.Scan(&tr.id, &tr.userID, &tr.b64); err != nil {
					tRows.Close()
					return err
				}
				totps = append(totps, tr)
			}
			tRows.Close()
			for _, tr := range totps {
				rawEnc, err := base64.StdEncoding.DecodeString(tr.b64)
				if err != nil {
					return err
				}
				aad := []byte("realm:" + rID.String() + ":user:" + tr.userID.String())
				newEnc, err := oldCipher.Reencrypt(authentity.UserTOTPPurpose, aad, rawEnc, newCipher)
				if err != nil {
					return fmt.Errorf("reencrypt user totp %s: %w", tr.id, err)
				}
				if _, err := tx.Exec(ctx, `UPDATE user_credentials SET secret_data = $1, updated_at = NOW() WHERE realm_id = $2 AND id = $3`, base64.StdEncoding.EncodeToString(newEnc), rID, tr.id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		aRows, err := tx.Query(ctx, `SELECT id, totp_secret_enc FROM administrators WHERE totp_secret_enc IS NOT NULL FOR UPDATE`)
		if err != nil {
			return err
		}
		type admRow struct {
			id  uuid.UUID
			enc []byte
		}
		var adms []admRow
		for aRows.Next() {
			var ar admRow
			if err := aRows.Scan(&ar.id, &ar.enc); err != nil {
				aRows.Close()
				return err
			}
			adms = append(adms, ar)
		}
		aRows.Close()
		for _, ar := range adms {
			newEnc, err := oldCipher.Reencrypt("admin_totp_secret", []byte("admin:"+ar.id.String()), ar.enc, newCipher)
			if err != nil {
				return fmt.Errorf("reencrypt admin totp %s: %w", ar.id, err)
			}
			if _, err := tx.Exec(ctx, `UPDATE administrators SET totp_secret_enc = $1, updated_at = NOW() WHERE id = $2`, newEnc, ar.id); err != nil {
				return err
			}
		}
		return nil
	})
}
