package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
)

// PostgresPoCRepository backs signing key and health operations with PostgreSQL 19 (under RLS)
// while delegating client/auth-code PoC storage until Phase 5 tables are added.
type PostgresPoCRepository struct {
	*MemoryPoCRepository
	pool   *pgxpool.Pool
	cipher *crypto.EnvelopeCipher
}

// NewPostgresPoCRepository creates a repository reading realm signing keys from PostgreSQL under RLS.
func NewPostgresPoCRepository(pool *pgxpool.Pool, cipher *crypto.EnvelopeCipher) *PostgresPoCRepository {
	return &PostgresPoCRepository{
		MemoryPoCRepository: NewMemoryPoCRepository(),
		pool:                pool,
		cipher:              cipher,
	}
}

// Health pings PostgreSQL.
func (r *PostgresPoCRepository) Health(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

// ActiveSigningKey loads and decrypts the active ES256 signing key inside WithinRealmTx.
func (r *PostgresPoCRepository) ActiveSigningKey(ctx context.Context, realmID uuid.UUID) (op.SigningKey, error) {
	var out *ECDSASigningKey
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var kid, alg string
		var privEnc []byte
		err := tx.QueryRow(ctx, `
			SELECT kid, algorithm, private_key_enc
			FROM signing_keys
			WHERE realm_id = $1 AND status = 'active'
			ORDER BY created_at DESC
			LIMIT 1
		`, realmID).Scan(&kid, &alg, &privEnc)
		if err != nil {
			return fmt.Errorf("load active signing key: %w", err)
		}
		priv, err := crypto.DecryptES256PrivateKey(r.cipher, realmID.String(), privEnc)
		if err != nil {
			return err
		}
		out = &ECDSASigningKey{
			KeyID:   kid,
			Alg:     jose.SignatureAlgorithm(alg),
			PrivKey: priv,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RealmKeySet returns active and verify_only public keys for JWKS publication inside WithinRealmTx.
func (r *PostgresPoCRepository) RealmKeySet(ctx context.Context, realmID uuid.UUID) ([]op.Key, error) {
	var keys []op.Key
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT kid, algorithm, public_jwk
			FROM signing_keys
			WHERE realm_id = $1 AND status IN ('active', 'verify_only')
			ORDER BY created_at DESC
		`, realmID)
		if err != nil {
			return fmt.Errorf("list signing keys: %w", err)
		}
		defer rows.Close()

		for rows.Next() {
			var kid, alg string
			var rawJWK []byte
			if err := rows.Scan(&kid, &alg, &rawJWK); err != nil {
				return err
			}
			var jwk jose.JSONWebKey
			if err := json.Unmarshal(rawJWK, &jwk); err != nil {
				return fmt.Errorf("unmarshal public jwk: %w", err)
			}
			keys = append(keys, &publicJWKAdapter{
				kid: kid,
				alg: jose.SignatureAlgorithm(alg),
				pub: jwk.Key,
			})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// SignatureAlgorithms returns supported signing algorithms for the realm.
func (r *PostgresPoCRepository) SignatureAlgorithms(ctx context.Context, realmID uuid.UUID) ([]jose.SignatureAlgorithm, error) {
	keys, err := r.RealmKeySet(ctx, realmID)
	if err != nil || len(keys) == 0 {
		return []jose.SignatureAlgorithm{jose.ES256}, nil
	}
	algs := make([]jose.SignatureAlgorithm, 0, len(keys))
	seen := make(map[jose.SignatureAlgorithm]struct{})
	for _, k := range keys {
		if _, ok := seen[k.Algorithm()]; !ok {
			seen[k.Algorithm()] = struct{}{}
			algs = append(algs, k.Algorithm())
		}
	}
	return algs, nil
}

type publicJWKAdapter struct {
	kid string
	alg jose.SignatureAlgorithm
	pub any
}

func (k *publicJWKAdapter) ID() string                         { return k.kid }
func (k *publicJWKAdapter) Algorithm() jose.SignatureAlgorithm { return k.alg }
func (k *publicJWKAdapter) Use() string                        { return "sig" }
func (k *publicJWKAdapter) Key() any                           { return k.pub }

var ErrRealmDisabled = errors.New("realm is disabled")
