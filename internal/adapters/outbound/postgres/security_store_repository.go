package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var (
	_ outbound.ReplayStore      = (*SecurityStoreRepository)(nil)
	_ outbound.DPoPNonceStore   = (*SecurityStoreRepository)(nil)
	_ outbound.IdempotencyStore = (*SecurityStoreRepository)(nil)
)

// SecurityStoreRepository persists anti-replay nonces, DPoP server nonces, and idempotent operations under RLS.
type SecurityStoreRepository struct {
	pool *pgxpool.Pool
}

// NewSecurityStoreRepository creates a PostgreSQL-backed security state store.
func NewSecurityStoreRepository(pool *pgxpool.Pool) *SecurityStoreRepository {
	return &SecurityStoreRepository{pool: pool}
}

// Consume atomically records one or more single-use identifiers in an independent realm transaction
// so that outer business rollbacks never reopen the replay window.
func (r *SecurityStoreRepository) Consume(ctx context.Context, realmID uuid.UUID, items ...oidcentity.ReplayItem) error {
	if len(items) == 0 {
		return nil
	}
	err := database.WithinIndependentRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return consumeReplayTx(ctx, tx, realmID, items...)
	})
	if err != nil {
		if errors.Is(err, oidcentity.ErrReplayDetected) {
			return oidcentity.ErrReplayDetected
		}
		return fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	return nil
}

// consumeReplayTx inserts single-use identifiers within tx and returns ErrReplayDetected when any
// of them was already recorded. Callers own the transaction and its independence.
func consumeReplayTx(ctx context.Context, tx pgx.Tx, realmID uuid.UUID, items ...oidcentity.ReplayItem) error {
	if len(items) == 0 {
		return nil
	}
	purposes := make([]string, len(items))
	scopeHashes := make([][]byte, len(items))
	tokenHashes := make([][]byte, len(items))
	expires := make([]time.Time, len(items))
	for i, it := range items {
		if it.Purpose == "" || it.ScopeKey == "" || it.TokenID == "" || it.ExpiresAt.IsZero() {
			return errors.New("incomplete replay item")
		}
		purposes[i] = string(it.Purpose)
		sh := sha256.Sum256([]byte(it.ScopeKey))
		th := sha256.Sum256([]byte(it.TokenID))
		scopeHashes[i] = sh[:]
		tokenHashes[i] = th[:]
		expires[i] = it.ExpiresAt.UTC()
	}

	if len(items) == 1 {
		var one int
		err := tx.QueryRow(ctx, `
			INSERT INTO replay_nonces (realm_id, purpose, scope_hash, token_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT DO NOTHING
			RETURNING 1
		`, realmID, purposes[0], scopeHashes[0], tokenHashes[0], expires[0]).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return oidcentity.ErrReplayDetected
		}
		return err
	}

	var inserted int
	err := tx.QueryRow(ctx, `
		WITH ins AS (
			INSERT INTO replay_nonces (realm_id, purpose, scope_hash, token_hash, expires_at)
			SELECT $1, u.purpose, u.scope_hash, u.token_hash, u.expires_at
			FROM UNNEST($2::text[], $3::bytea[], $4::bytea[], $5::timestamptz[])
				AS u(purpose, scope_hash, token_hash, expires_at)
			ON CONFLICT DO NOTHING
			RETURNING 1
		)
		SELECT COUNT(*) FROM ins
	`, realmID, purposes, scopeHashes, tokenHashes, expires).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(items) {
		return oidcentity.ErrReplayDetected
	}
	return nil
}

// Issue creates and persists a short-lived server DPoP nonce bound to realmID, role, and jkt.
func (r *SecurityStoreRepository) Issue(ctx context.Context, realmID uuid.UUID, role oidcentity.DPoPNonceRole, jkt string, ttl time.Duration) (string, error) {
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	rawNonce := base64.RawURLEncoding.EncodeToString(rawBytes)
	hash := sha256.Sum256([]byte(rawNonce))
	expiresAt := time.Now().UTC().Add(ttl)

	err := database.WithinIndependentRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO dpop_nonces (realm_id, role, nonce_hash, jkt, expires_at)
			VALUES ($1, $2, $3, $4, $5)
		`, realmID, string(role), hash[:], jkt, expiresAt)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	return rawNonce, nil
}

// Verify checks whether rawNonce is valid and unexpired for (realmID, role, jkt).
func (r *SecurityStoreRepository) Verify(ctx context.Context, realmID uuid.UUID, role oidcentity.DPoPNonceRole, jkt, rawNonce string) (bool, error) {
	if rawNonce == "" {
		return false, nil
	}
	hash := sha256.Sum256([]byte(rawNonce))
	var valid bool
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM dpop_nonces
				WHERE realm_id = $1 AND role = $2 AND nonce_hash = $3 AND jkt = $4 AND expires_at > clock_timestamp()
			)
		`, realmID, string(role), hash[:], jkt).Scan(&valid)
	})
	if err != nil {
		return false, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	return valid, nil
}

// Claim reserves an idempotency slot inside the active realm transaction or returns the
// previously completed response if the same request_digest was already executed.
func (r *SecurityStoreRepository) Claim(ctx context.Context, realmID, actorClientRefID uuid.UUID, operation, idempotencyKey string, requestDigest []byte) (*oidcentity.IdempotentResponse, error) {
	var existing *oidcentity.IdempotentResponse
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var statusCode int
		err := tx.QueryRow(ctx, `
			INSERT INTO idempotent_operations (
				realm_id, actor_client_ref_id, operation, idempotency_key, request_digest, status_code, expires_at
			) VALUES ($1, $2, $3, $4, $5, 0, clock_timestamp() + interval '24 hours')
			ON CONFLICT (realm_id, actor_client_ref_id, operation, idempotency_key) DO NOTHING
			RETURNING status_code
		`, realmID, actorClientRefID, operation, idempotencyKey, requestDigest).Scan(&statusCode)
		if err == nil {
			// Newly claimed slot; caller will call Complete before committing.
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		var storedDigest []byte
		var rawHeaders, rawBody []byte
		err = tx.QueryRow(ctx, `
			SELECT request_digest, status_code, response_headers, response_body
			FROM idempotent_operations
			WHERE realm_id = $1 AND actor_client_ref_id = $2 AND operation = $3 AND idempotency_key = $4
			FOR UPDATE
		`, realmID, actorClientRefID, operation, idempotencyKey).Scan(&storedDigest, &statusCode, &rawHeaders, &rawBody)
		if err != nil {
			return err
		}
		if !bytes.Equal(storedDigest, requestDigest) {
			return oidcentity.ErrIdempotencyConflict
		}
		if statusCode == 0 {
			// Previous attempt left an incomplete row (should not occur on normal rollbacks).
			return nil
		}
		headers := make(map[string]string)
		if len(rawHeaders) > 0 {
			_ = json.Unmarshal(rawHeaders, &headers)
		}
		existing = &oidcentity.IdempotentResponse{
			StatusCode: statusCode,
			Headers:    headers,
			Body:       rawBody,
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, oidcentity.ErrIdempotencyConflict) {
			return nil, oidcentity.ErrIdempotencyConflict
		}
		return nil, fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	return existing, nil
}

// Complete stores the response of a claimed idempotent operation in the active realm transaction.
func (r *SecurityStoreRepository) Complete(ctx context.Context, realmID, actorClientRefID uuid.UUID, operation, idempotencyKey string, resp oidcentity.IdempotentResponse, ttl time.Duration) error {
	rawHeaders, err := json.Marshal(resp.Headers)
	if err != nil {
		return err
	}
	var bodyArg any
	if len(resp.Body) > 0 {
		bodyArg = json.RawMessage(resp.Body)
	}
	expiresAt := time.Now().UTC().Add(ttl)
	err = database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		// 'E': a statement of the operation already failed in this transaction.
		if tx.Conn().PgConn().TxStatus() == 'E' {
			return oidcentity.ErrIdempotencyTxAborted
		}
		tag, err := tx.Exec(ctx, `
			UPDATE idempotent_operations
			SET status_code = $5, response_headers = $6, response_body = $7, expires_at = $8
			WHERE realm_id = $1 AND actor_client_ref_id = $2 AND operation = $3 AND idempotency_key = $4
		`, realmID, actorClientRefID, operation, idempotencyKey, resp.StatusCode, rawHeaders, bodyArg, expiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("idempotency slot missing")
		}
		return nil
	})
	if errors.Is(err, oidcentity.ErrIdempotencyTxAborted) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
	return nil
}
