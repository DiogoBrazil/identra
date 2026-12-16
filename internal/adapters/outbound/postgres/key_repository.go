package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	notify "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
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

// RotateMasterKey runs offline. All RLS scopes must commit together, including global jobs.
func (r *KeyStoreRepository) RotateMasterKey(ctx context.Context, oldCipher, newCipher outbound.EnvelopeCipher, hasher outbound.SensitiveIndexHasher) error {
	if oldCipher == nil || newCipher == nil || hasher == nil {
		return errors.New("both ciphers and the new index hasher are required")
	}
	rot := keyRotation{oldCipher, newCipher, hasher}
	return database.WithinTx(ctx, r.pool, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended('identra.master_rotation',0))").Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return errors.New("master key rotation already running")
		}
		rows, err := tx.Query(ctx, "SELECT id FROM realms ORDER BY id")
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.Exec(ctx, "SELECT set_config('identra.realm_id',$1,true)", id.String()); err != nil {
				return err
			}
			if err := rot.realm(ctx, tx, id); err != nil {
				return fmt.Errorf("rotate realm %s: %w", id, err)
			}
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('identra.realm_id','',true), set_config('identra.global_notify','true',true)"); err != nil {
			return err
		}
		return rot.global(ctx, tx)
	})
}

type keyRotation struct {
	old, next outbound.EnvelopeCipher
	hasher    outbound.SensitiveIndexHasher
}

type rotationRow struct{ ID uuid.UUID }

func (r rotationRow) cursor() uuid.UUID { return r.ID }

// Each query selects a stable UUID key first, with $1 as the exclusive lower bound.
func rotatePages[T interface{ cursor() uuid.UUID }](ctx context.Context, tx pgx.Tx, query string, apply func(T) error, args ...any) error {
	var last *uuid.UUID
	for {
		rows, err := tx.Query(ctx, query, append([]any{last}, args...)...)
		if err != nil {
			return err
		}
		batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[T])
		if err != nil {
			return err
		}
		for _, item := range batch {
			if err := apply(item); err != nil {
				return err
			}
		}
		if len(batch) < 256 {
			return nil
		}
		id := batch[len(batch)-1].cursor()
		last = &id
	}
}

func (k keyRotation) realm(ctx context.Context, tx pgx.Tx, rid uuid.UUID) error {
	type signing struct {
		rotationRow
		Enc []byte
	}
	err := rotatePages(ctx, tx, `SELECT id,private_key_enc FROM signing_keys WHERE realm_id=$2 AND ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT 256 FOR UPDATE`, func(row signing) error {
		enc, err := k.old.Reencrypt(signingKeyPurpose, []byte("realm:"+rid.String()), row.Enc, k.next)
		if err != nil {
			return fmt.Errorf("signing key %s: %w", row.ID, err)
		}
		_, err = tx.Exec(ctx, "UPDATE signing_keys SET private_key_enc=$1,key_version=key_version+1 WHERE id=$2 AND realm_id=$3", enc, row.ID, rid)
		return err
	}, rid)
	if err != nil {
		return err
	}
	type factor struct {
		rotationRow
		User    uuid.UUID
		Active  string
		Pending *string
	}
	err = rotatePages(ctx, tx, `SELECT id,user_id,secret_data,pending_secret_data FROM user_credentials WHERE realm_id=$2 AND type='totp' AND ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT 256 FOR UPDATE`, func(row factor) error {
		aad := []byte("realm:" + rid.String() + ":user:" + row.User.String())
		for _, value := range []*string{&row.Active, row.Pending} {
			if value == nil {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(*value)
			if err != nil {
				return err
			}
			enc, err := k.old.Reencrypt(authentity.UserTOTPPurpose, aad, raw, k.next)
			if err != nil {
				return fmt.Errorf("user TOTP %s: %w", row.ID, err)
			}
			*value = base64.StdEncoding.EncodeToString(enc)
		}
		_, err := tx.Exec(ctx, "UPDATE user_credentials SET secret_data=$1,pending_secret_data=$2,updated_at=now() WHERE id=$3 AND realm_id=$4", row.Active, row.Pending, row.ID, rid)
		return err
	}, rid)
	if err != nil {
		return err
	}
	return k.indexes(ctx, tx, rid)
}

func (k keyRotation) indexes(ctx context.Context, tx pgx.Tx, rid uuid.UUID) error {
	var def identity.SchemaDefinition
	err := tx.QueryRow(ctx, "SELECT definition FROM user_schema_versions WHERE realm_id=$1 AND status='published'", rid).Scan(&def)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users WHERE realm_id=$1)", rid).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("users without a published schema")
		}
		return nil
	}
	if err != nil {
		return err
	}
	for _, a := range def.Attributes {
		if a.ID == uuid.Nil() {
			return errors.New("published attribute missing stable ID")
		}
	}
	compiled, err := identity.PrepareAndCompile(def)
	if err != nil {
		return err
	}
	var sensitive []identity.AttributeDefinition
	for _, a := range def.Attributes {
		if a.Sensitive && (a.Unique || a.LoginIdentifier) {
			sensitive = append(sensitive, a)
		}
	}
	if len(sensitive) == 0 {
		return nil
	}
	for _, a := range sensitive {
		if _, err := tx.Exec(ctx, "DELETE FROM user_unique_attributes WHERE realm_id=$1 AND attribute_id=$2", rid, a.ID); err != nil {
			return err
		}
	}
	type profile struct {
		rotationRow
		Attrs map[string]any
	}
	return rotatePages(ctx, tx, `SELECT id,attributes FROM users WHERE realm_id=$2 AND ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT 256 FOR UPDATE`, func(u profile) error {
		if _, err := compiled.ValidateAttributes(u.Attrs); err != nil {
			return fmt.Errorf("invalid profile %s during rotation", u.ID)
		}
		var entries []identity.UniqueAttributeEntry
		for _, a := range sensitive {
			v := u.Attrs[a.Name]
			if v == nil {
				continue
			}
			n, err := identity.IndexValue(rid, a, v, k.hasher.DeriveIndexValue)
			if err != nil {
				return err
			}
			entries = append(entries, identity.UniqueAttributeEntry{AttributeID: a.ID, NormalizedValue: n, IsLoginIdentifier: a.LoginIdentifier})
		}
		return insertUniqueEntries(ctx, tx, rid, u.ID, entries)
	}, rid)
}

func (k keyRotation) global(ctx context.Context, tx pgx.Tx) error {
	type admin struct {
		rotationRow
		Active, Pending []byte
	}
	err := rotatePages(ctx, tx, `SELECT id,totp_secret_enc,totp_pending_secret_enc FROM administrators WHERE (totp_secret_enc IS NOT NULL OR totp_pending_secret_enc IS NOT NULL) AND ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT 256 FOR UPDATE`, func(a admin) error {
		for _, secret := range []*[]byte{&a.Active, &a.Pending} {
			if *secret == nil {
				continue
			}
			enc, err := k.old.Reencrypt("admin_totp_secret", []byte("admin:"+a.ID.String()), *secret, k.next)
			if err != nil {
				return fmt.Errorf("admin TOTP %s: %w", a.ID, err)
			}
			*secret = enc
		}
		_, err := tx.Exec(ctx, "UPDATE administrators SET totp_secret_enc=$1,totp_pending_secret_enc=$2,updated_at=now() WHERE id=$3", a.Active, a.Pending, a.ID)
		return err
	})
	if err != nil {
		return err
	}
	type job struct {
		rotationRow
		Realm              *uuid.UUID
		Recipient, Payload []byte
	}
	if err := rotatePages(ctx, tx, `SELECT id,realm_id,recipient_enc,payload_enc FROM notification_outbox WHERE ($1::uuid IS NULL OR id>$1) ORDER BY id LIMIT 256 FOR UPDATE`, func(j job) error {
		for _, secret := range []*[]byte{&j.Recipient, &j.Payload} {
			enc, err := k.old.Reencrypt(notify.OutboxPurpose, notify.OutboxAAD(j.Realm, j.ID), *secret, k.next)
			if err != nil {
				return fmt.Errorf("outbox %s: %w", j.ID, err)
			}
			*secret = enc
		}
		_, err := tx.Exec(ctx, "UPDATE notification_outbox SET recipient_enc=$1,payload_enc=$2 WHERE id=$3", j.Recipient, j.Payload, j.ID)
		return err
	}); err != nil {
		return err
	}
	// Rate-limit bucket keys are one-way HMAC-SHA256 digests derived from MASTER_KEY (no plaintext
	// identifier is stored). Purge old-key rows atomically with rotation so unreachable digests do
	// not linger in the table; on rollback, the prior buckets remain intact.
	_, err = tx.Exec(ctx, "DELETE FROM rate_limit_buckets")
	return err
}
