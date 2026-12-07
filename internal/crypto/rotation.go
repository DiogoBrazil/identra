package crypto

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// KeyStatus represents the lifecycle state of a realm's signing key.
type KeyStatus string

const (
	KeyStatusActive     KeyStatus = "active"
	KeyStatusVerifyOnly KeyStatus = "verify_only"
	KeyStatusRevoked    KeyStatus = "revoked"
)

// RotationMode distinguishes scheduled non-disruptive rotation from emergency revocation.
type RotationMode string

const (
	RotationPeriodic  RotationMode = "periodic"
	RotationEmergency RotationMode = "emergency"
)

// RealmKeyMetadata exposes public key metadata (never encrypted private key bytes).
type RealmKeyMetadata struct {
	ID         uuid.UUID       `json:"id"`
	RealmID    uuid.UUID       `json:"realm_id"`
	KID        string          `json:"kid"`
	Algorithm  string          `json:"algorithm"`
	Status     KeyStatus       `json:"status"`
	PublicJWK  json.RawMessage `json:"public_jwk"`
	KeyVersion int             `json:"key_version"`
	ExpiresAt  *time.Time      `json:"expires_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// KeyStoreRepository manages realm signing key inspection and rotation.
type KeyStoreRepository interface {
	ListRealmKeys(ctx context.Context, realmID uuid.UUID) ([]RealmKeyMetadata, error)
	RotateRealmKey(ctx context.Context, realmID uuid.UUID, newKey GeneratedSigningKey, mode RotationMode, gracePeriod time.Duration, auditEvent audit.Event) (RealmKeyMetadata, error)
}

// PostgresKeyStoreRepository implements KeyStoreRepository over PostgreSQL 19 within WithinRealmTx.
type PostgresKeyStoreRepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresKeyStoreRepository creates a PostgreSQL-backed realm key store repository.
func NewPostgresKeyStoreRepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresKeyStoreRepository {
	return &PostgresKeyStoreRepository{pool: pool, auditSvc: auditSvc}
}

func (r *PostgresKeyStoreRepository) ListRealmKeys(ctx context.Context, realmID uuid.UUID) ([]RealmKeyMetadata, error) {
	var out []RealmKeyMetadata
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
		out = make([]RealmKeyMetadata, 0)
		for rows.Next() {
			var k RealmKeyMetadata
			if err := rows.Scan(&k.ID, &k.RealmID, &k.KID, &k.Algorithm, &k.Status, &k.PublicJWK, &k.KeyVersion, &k.ExpiresAt, &k.CreatedAt); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

func (r *PostgresKeyStoreRepository) RotateRealmKey(
	ctx context.Context,
	realmID uuid.UUID,
	newKey GeneratedSigningKey,
	mode RotationMode,
	gracePeriod time.Duration,
	auditEvent audit.Event,
) (RealmKeyMetadata, error) {
	if mode != RotationPeriodic && mode != RotationEmergency {
		return RealmKeyMetadata{}, errors.New("rotation mode must be periodic or emergency")
	}
	if mode == RotationPeriodic && gracePeriod <= 0 {
		gracePeriod = 24 * time.Hour
	}

	var created RealmKeyMetadata
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var lockedRealm uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM realms WHERE id = $1 FOR UPDATE`, realmID).Scan(&lockedRealm); err != nil {
			return fmt.Errorf("lock realm for signing key rotation: %w", err)
		}
		switch mode {
		case RotationPeriodic:
			exp := time.Now().UTC().Add(gracePeriod)
			if _, err := tx.Exec(ctx, `
				UPDATE signing_keys
				SET status = 'verify_only', expires_at = $1
				WHERE realm_id = $2 AND status = 'active'
			`, exp, realmID); err != nil {
				return err
			}
		case RotationEmergency:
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

		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = created.ID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
	return created, err
}

// RotateMasterKey re-encrypts all envelope-encrypted secrets across realms, administrators,
// and notification outbox items from oldCipher to newCipher.
func RotateMasterKey(ctx context.Context, pool *pgxpool.Pool, oldCipher, newCipher *EnvelopeCipher) error {
	if oldCipher == nil || newCipher == nil {
		return errors.New("both oldCipher and newCipher are required")
	}

	// 1. Collect all realm IDs
	rows, err := pool.Query(ctx, `SELECT id FROM realms`)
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

	// 2. Re-encrypt per-realm signing_keys and user TOTP secrets inside WithinRealmTx
	for _, rID := range realmIDs {
		err := database.WithinRealmTx(ctx, pool, rID, func(tx pgx.Tx) error {
			// signing_keys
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
				newEnc, err := oldCipher.Reencrypt(newCipher, signingKeyPurpose, []byte("realm:"+rID.String()), kr.enc)
				if err != nil {
					return fmt.Errorf("reencrypt signing key %s: %w", kr.id, err)
				}
				if _, err := tx.Exec(ctx, `UPDATE signing_keys SET private_key_enc = $1, key_version = key_version + 1 WHERE realm_id = $2 AND id = $3`, newEnc, rID, kr.id); err != nil {
					return err
				}
			}

			// user TOTP credentials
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
				newEnc, err := oldCipher.Reencrypt(newCipher, "user_totp_secret", aad, rawEnc)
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

	// 3. Re-encrypt administrator TOTP secrets
	return database.WithinGlobalAuditTx(ctx, pool, func(tx pgx.Tx) error {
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
			newEnc, err := oldCipher.Reencrypt(newCipher, "admin_totp_secret", []byte("admin:"+ar.id.String()), ar.enc)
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
