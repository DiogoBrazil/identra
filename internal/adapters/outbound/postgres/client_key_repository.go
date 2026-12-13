package postgres

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/shared/secjson"
)

var _ outbound.ClientPublicKeyRepository = (*ClientPublicKeyRepository)(nil)

// ClientPublicKeyRepository manages client_public_keys over PostgreSQL 19 under RLS.
type ClientPublicKeyRepository struct {
	pool *pgxpool.Pool
}

// NewClientPublicKeyRepository creates a PostgreSQL-backed ClientPublicKeyRepository.
func NewClientPublicKeyRepository(pool *pgxpool.Pool) *ClientPublicKeyRepository {
	return &ClientPublicKeyRepository{pool: pool}
}

func (r *ClientPublicKeyRepository) RegisterPublicKey(ctx context.Context, key cliententity.ClientPublicKey) (cliententity.ClientPublicKey, error) {
	var created cliententity.ClientPublicKey
	err := database.WithinRealmTx(ctx, r.pool, key.RealmID, func(tx pgx.Tx) error {
		var clientType string
		if err := tx.QueryRow(ctx, `
			SELECT client_type FROM clients
			WHERE realm_id = $1 AND id = $2
			FOR SHARE
		`, key.RealmID, key.ClientRefID).Scan(&clientType); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cliententity.ErrClientNotFound
			}
			return fmt.Errorf("lookup client for key registration: %w", err)
		}
		if cliententity.ClientType(clientType) != cliententity.TypeConfidential {
			return cliententity.ErrPublicClientKeysUnsupported
		}

		row := tx.QueryRow(ctx, `
			INSERT INTO client_public_keys (
				id, realm_id, client_ref_id, purpose, kid, public_jwk, thumbprint, description, not_before, expires_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, realm_id, client_ref_id, purpose, kid, public_jwk, thumbprint, description, not_before, expires_at, revoked_at, created_at
		`, key.ID, key.RealmID, key.ClientRefID, string(key.Purpose), key.KID, []byte(key.PublicJWK), key.Thumbprint, key.Description, key.NotBefore, key.ExpiresAt)
		if err := scanClientPublicKey(row, &created); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				if pgErr.ConstraintName == "client_public_keys_realm_id_thumbprint_key" {
					return cliententity.ErrClientKeyMaterialReused
				}
				return cliententity.ErrClientKeyConflict
			}
			return err
		}
		return nil
	})
	return created, err
}

func (r *ClientPublicKeyRepository) ListPublicKeys(ctx context.Context, realmID, clientRefID uuid.UUID) ([]cliententity.ClientPublicKey, error) {
	var out []cliententity.ClientPublicKey
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, client_ref_id, purpose, kid, public_jwk, thumbprint, description, not_before, expires_at, revoked_at, created_at
			FROM client_public_keys
			WHERE realm_id = $1 AND client_ref_id = $2
			ORDER BY created_at DESC
		`, realmID, clientRefID)
		if err != nil {
			return fmt.Errorf("list client public keys: %w", err)
		}
		defer rows.Close()

		out = make([]cliententity.ClientPublicKey, 0)
		for rows.Next() {
			var k cliententity.ClientPublicKey
			if err := scanClientPublicKey(rows, &k); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

func (r *ClientPublicKeyRepository) GetPublicKey(ctx context.Context, realmID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error) {
	var out cliententity.ClientPublicKey
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT id, realm_id, client_ref_id, purpose, kid, public_jwk, thumbprint, description, not_before, expires_at, revoked_at, created_at
			FROM client_public_keys
			WHERE realm_id = $1 AND client_ref_id = $2 AND id = $3
		`, realmID, clientRefID, keyID)
		return scanClientPublicKey(row, &out)
	})
	return out, err
}

func (r *ClientPublicKeyRepository) RevokePublicKey(ctx context.Context, realmID, clientRefID, keyID uuid.UUID) (cliententity.ClientPublicKey, error) {
	var out cliententity.ClientPublicKey
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			UPDATE client_public_keys
			SET revoked_at = COALESCE(revoked_at, clock_timestamp())
			WHERE realm_id = $1 AND client_ref_id = $2 AND id = $3
			RETURNING id, realm_id, client_ref_id, purpose, kid, public_jwk, thumbprint, description, not_before, expires_at, revoked_at, created_at
		`, realmID, clientRefID, keyID)
		return scanClientPublicKey(row, &out)
	})
	return out, err
}

// LookupActivePublicKey resolves an active key without consuming any replay identifier.
// Request verifiers must use AcceptWithActiveKey instead.
func (r *ClientPublicKeyRepository) LookupActivePublicKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) (*ecdsa.PublicKey, uuid.UUID, []byte, error) {
	var pub *ecdsa.PublicKey
	var ref uuid.UUID
	var thumbprint []byte
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var err error
		pub, ref, thumbprint, err = lockActivePublicKey(ctx, tx, realmID, clientID, purpose, kid)
		return err
	})
	return pub, ref, thumbprint, err
}

// AcceptWithActiveKey locks the active key and its client FOR SHARE, runs verify (pure CPU work:
// it must not perform I/O or use the pool), and records the returned replay identifier, all in
// one independent transaction on a single connection. A concurrent revocation therefore waits
// for this commit, giving an observable acceptance order, while no request ever holds one pooled
// connection while waiting for another. The transaction is independent of any business
// transaction bound to ctx, so a later business rollback never reopens the replay window.
func (r *ClientPublicKeyRepository) AcceptWithActiveKey(ctx context.Context, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string, verify func(pub *ecdsa.PublicKey, clientRefID uuid.UUID) (oidcentity.ReplayItem, error)) (uuid.UUID, []byte, error) {
	var ref uuid.UUID
	var thumbprint []byte
	var verifyErr error
	err := database.WithinIndependentRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		pub, clientRefID, tp, err := lockActivePublicKey(ctx, tx, realmID, clientID, purpose, kid)
		if err != nil {
			return err
		}
		item, err := verify(pub, clientRefID)
		if err != nil {
			verifyErr = err
			return err
		}
		if err := consumeReplayTx(ctx, tx, realmID, item); err != nil {
			return err
		}
		ref, thumbprint = clientRefID, tp
		return nil
	})
	switch {
	case err == nil:
		return ref, thumbprint, nil
	case verifyErr != nil:
		return uuid.Nil(), nil, verifyErr
	case errors.Is(err, cliententity.ErrClientKeyNotFound), errors.Is(err, oidcentity.ErrReplayDetected):
		return uuid.Nil(), nil, err
	default:
		return uuid.Nil(), nil, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
}

func lockActivePublicKey(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, clientID string, purpose cliententity.KeyPurpose, kid string) (*ecdsa.PublicKey, uuid.UUID, []byte, error) {
	var rawJWK, thumbprint []byte
	var clientRefID uuid.UUID
	err := tx.QueryRow(ctx, `
		SELECT k.public_jwk, k.client_ref_id, k.thumbprint
		FROM client_public_keys k
		JOIN clients c ON c.realm_id = k.realm_id AND c.id = k.client_ref_id
		WHERE k.realm_id = $1
		  AND c.client_id = $2
		  AND c.status = 'active'
		  AND c.client_type = 'confidential'
		  AND k.purpose = $3
		  AND k.kid = $4
		  AND k.revoked_at IS NULL
		  AND (k.not_before IS NULL OR k.not_before <= clock_timestamp())
		  AND (k.expires_at IS NULL OR k.expires_at > clock_timestamp())
		FOR SHARE OF k, c
	`, realmID, clientID, string(purpose), kid).Scan(&rawJWK, &clientRefID, &thumbprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, uuid.Nil(), nil, cliententity.ErrClientKeyNotFound
	}
	if err != nil {
		return nil, uuid.Nil(), nil, fmt.Errorf("lookup active client public key: %w", err)
	}
	parsed, err := secjson.ParseStrictP256PublicJWK(rawJWK)
	if err != nil {
		return nil, uuid.Nil(), nil, fmt.Errorf("stored client public key invalid: %w", err)
	}
	return parsed.PublicKey, clientRefID, thumbprint, nil
}

func (r *ClientPublicKeyRepository) HasThumbprintInRealm(ctx context.Context, realmID uuid.UUID, thumbprint []byte) (bool, error) {
	var exists bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM client_public_keys
				WHERE realm_id = $1 AND thumbprint = $2
			)
		`, realmID, thumbprint).Scan(&exists)
	})
	return exists, err
}

func scanClientPublicKey(row pgx.Row, out *cliententity.ClientPublicKey) error {
	var rawJWK []byte
	var purpose string
	err := row.Scan(
		&out.ID, &out.RealmID, &out.ClientRefID, &purpose, &out.KID,
		&rawJWK, &out.Thumbprint, &out.Description, &out.NotBefore, &out.ExpiresAt, &out.RevokedAt, &out.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return cliententity.ErrClientKeyNotFound
		}
		return err
	}
	out.Purpose = cliententity.KeyPurpose(purpose)
	out.PublicJWK = rawJWK
	out.ThumbprintJKT = base64.RawURLEncoding.EncodeToString(out.Thumbprint)
	out.Status = out.ComputeStatus(time.Now().UTC())
	return nil
}

// Shared locks serialize key writes with revocation of either the global role or the realm delegation.
func (r *ClientPublicKeyRepository) RequireCredentialAuthority(ctx context.Context, realmID, administratorID uuid.UUID, globalOnly bool) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var global bool
		err := tx.QueryRow(ctx, "SELECT is_global_admin FROM administrators WHERE enabled AND id=$1 FOR SHARE", administratorID).Scan(&global)
		if errors.Is(err, pgx.ErrNoRows) {
			return cliententity.ErrCredentialAuthority
		}
		if err != nil || global {
			return err
		}
		if globalOnly {
			return cliententity.ErrCredentialAuthority
		}
		var granted bool
		err = tx.QueryRow(ctx, "SELECT manage_client_credentials FROM administrator_memberships WHERE realm_id=$1 AND administrator_id=$2 FOR SHARE", realmID, administratorID).Scan(&granted)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !granted) {
			return cliententity.ErrCredentialAuthority
		}
		return err
	})
}

func (r *ClientPublicKeyRepository) SetCredentialDelegation(ctx context.Context, realmID, administratorID uuid.UUID, granted bool) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE administrator_memberships SET manage_client_credentials=$3 WHERE realm_id=$1 AND administrator_id=$2", realmID, administratorID, granted)
		if err == nil && tag.RowsAffected() != 1 {
			return cliententity.ErrRealmMemberNotFound
		}
		return err
	})
}

func (r *ClientPublicKeyRepository) ListCredentialDelegates(ctx context.Context, realmID uuid.UUID) ([]cliententity.CredentialDelegate, error) {
	var members []cliententity.CredentialDelegate
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT a.id,a.email,m.manage_client_credentials FROM administrator_memberships m JOIN administrators a ON a.id=m.administrator_id WHERE m.realm_id=$1 AND NOT a.is_global_admin ORDER BY a.email", realmID)
		if err != nil {
			return err
		}
		members, err = pgx.CollectRows(rows, pgx.RowToStructByPos[cliententity.CredentialDelegate])
		return err
	})
	return members, err
}

func (r *ClientPublicKeyRepository) LockClientForDeletion(ctx context.Context, realmID, clientID uuid.UUID) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, "SELECT id FROM clients WHERE realm_id=$1 AND id=$2 FOR UPDATE", realmID, clientID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return cliententity.ErrClientNotFound
		}
		return err
	})
}
