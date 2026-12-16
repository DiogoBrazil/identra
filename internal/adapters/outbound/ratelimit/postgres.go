package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

const (
	defaultPGTimeout     = 250 * time.Millisecond
	minBucketExpiryGrace = 5 * time.Minute
)

// gcraResult is the deterministic outcome of evaluating one GCRA bucket at time now.
// GCRA with emission interval T = 1/rate and burst offset tau = (burst - 1)*T is
// mathematically equivalent to a Token Bucket of capacity `burst` and refill `rate`.
type gcraResult struct {
	Allowed    bool
	NewTAT     time.Time
	ExpiresAt  time.Time
	Remaining  int
	RetryAfter time.Duration
}

// evaluateGCRA computes the next GCRA state for a single request arriving at `now`.
// A zero `tat` represents a fresh (full) bucket.
func evaluateGCRA(now, tat time.Time, rule Rule) gcraResult {
	emit := rule.EmissionInterval()
	burstTol := time.Duration(rule.Burst-1) * emit
	base := now
	if tat.After(now) {
		base = tat
	}
	limitInstant := now.Add(burstTol)
	if base.After(limitInstant) {
		return gcraResult{
			Allowed:    false,
			NewTAT:     tat,
			Remaining:  0,
			RetryAfter: base.Sub(limitInstant),
		}
	}
	newTAT := base.Add(emit)
	fullAt := now.Add(time.Duration(rule.Burst) * emit)
	remDur := fullAt.Sub(newTAT)
	rem := 0
	if remDur > 0 && emit > 0 {
		rem = int(remDur / emit)
		if rem >= rule.Burst {
			rem = rule.Burst - 1
		}
	}
	grace := max(rule.FullRecoveryDuration(), minBucketExpiryGrace)
	return gcraResult{
		Allowed:   true,
		NewTAT:    newTAT,
		ExpiresAt: newTAT.Add(grace),
		Remaining: rem,
	}
}

// refundGCRA computes the updated TAT after refunding 1 token, clamped to now (full capacity).
func refundGCRA(now, tat time.Time, rule Rule) time.Time {
	emit := rule.EmissionInterval()
	if !tat.After(now) {
		return now
	}
	reduced := tat.Add(-emit)
	if reduced.Before(now) {
		return now
	}
	return reduced
}

// PostgresOptions configures PostgresLimiter construction.
type PostgresOptions struct {
	Pool     *pgxpool.Pool
	Catalog  Catalog
	Hasher   *KeyHasher
	Timeout  time.Duration
	Observer Observer
}

// PostgresLimiter enforces multi-dimensional GCRA (Token Bucket equivalent) rate limits
// across all Identra instances using a conventional LOGGED PostgreSQL table.
// Multi-dimensional checks run inside a single short independent transaction ordered by key_hash
// (deadlock-free) and roll back atomically if any dimension denies.
type PostgresLimiter struct {
	pool     *pgxpool.Pool
	catalog  Catalog
	hasher   *KeyHasher
	timeout  time.Duration
	observer Observer
}

// NewPostgresLimiter constructs a validated PostgreSQL-backed GCRA rate limiter.
func NewPostgresLimiter(opts PostgresOptions) (*PostgresLimiter, error) {
	if opts.Pool == nil {
		return nil, errors.New("postgres rate limiter requires a non-nil pgxpool.Pool")
	}
	cat := opts.Catalog
	if len(cat.Policies) == 0 {
		cat = DefaultCatalog()
	}
	if err := cat.Validate(); err != nil {
		return nil, err
	}
	hasher := opts.Hasher
	if hasher == nil {
		hasher = NewKeyHasher(nil)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultPGTimeout
	}
	return &PostgresLimiter{
		pool:     opts.Pool,
		catalog:  cat.Clone(),
		hasher:   hasher,
		timeout:  timeout,
		observer: opts.Observer,
	}, nil
}

type pgResolvedSubject struct {
	dimension string
	hash      [32]byte
	rule      Rule
}

func (p *PostgresLimiter) resolveSubjects(policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects []outbound.RateLimitSubject) []pgResolvedSubject {
	resolved := make([]pgResolvedSubject, 0, len(subjects))
	for _, s := range subjects {
		if s.Dimension == "" || s.Key == "" {
			continue
		}
		_, rule, ok := p.catalog.Lookup(policy, s.Dimension)
		if !ok {
			continue
		}
		h := p.hasher.Hash(policy, realmID, s.Dimension, s.Key)
		dup := false
		for _, existing := range resolved {
			if existing.hash == h {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		resolved = append(resolved, pgResolvedSubject{
			dimension: s.Dimension,
			hash:      h,
			rule:      rule,
		})
	}
	// Strict ascending order on key_hash prevents row-lock deadlocks across concurrent transactions.
	slices.SortFunc(resolved, func(a, b pgResolvedSubject) int {
		return bytes.Compare(a.hash[:], b.hash[:])
	})
	return resolved
}

// Allow atomically evaluates and consumes 1 token across all resolved subjects inside one
// short independent PostgreSQL transaction. Returns ErrRateLimitUnavailable if PG fails (fail-closed).
func (p *PostgresLimiter) Allow(ctx context.Context, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	resolved := p.resolveSubjects(policy, realmID, subjects)
	if len(resolved) == 0 {
		return outbound.RateLimitDecision{Allowed: true}, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	tx, err := p.pool.BeginTx(opCtx, pgx.TxOptions{})
	if err != nil {
		return p.storeUnavailable(err)
	}
	defer func() {
		_ = tx.Rollback(context.Background())
	}()

	keyHashes := make([][]byte, len(resolved))
	for i, rs := range resolved {
		b := make([]byte, 32)
		copy(b, rs.hash[:])
		keyHashes[i] = b
	}

	// Ensure candidate rows exist inside this transaction so concurrent new-key requests serialize
	// cleanly on the primary key. If any dimension denies below, Rollback undoes any inserts (no ghost rows).
	if _, err := tx.Exec(opCtx, `
		INSERT INTO rate_limit_buckets (policy, key_hash, tat, expires_at)
		SELECT $1, u.key_hash, clock_timestamp(), clock_timestamp() + interval '5 minutes'
		FROM UNNEST($2::bytea[]) AS u(key_hash)
		ON CONFLICT (policy, key_hash) DO NOTHING
	`, string(policy), keyHashes); err != nil {
		return p.storeUnavailable(err)
	}

	rows, err := tx.Query(opCtx, `
		SELECT key_hash, tat, clock_timestamp()
		FROM rate_limit_buckets
		WHERE policy = $1 AND key_hash = ANY($2::bytea[])
		ORDER BY key_hash
		FOR UPDATE
	`, string(policy), keyHashes)
	if err != nil {
		return p.storeUnavailable(err)
	}

	tats := make(map[[32]byte]time.Time, len(resolved))
	var dbNow time.Time
	for rows.Next() {
		var kh []byte
		var tat, nowTS time.Time
		if err := rows.Scan(&kh, &tat, &nowTS); err != nil {
			rows.Close()
			return p.storeUnavailable(err)
		}
		if len(kh) == 32 {
			var k32 [32]byte
			copy(k32[:], kh)
			tats[k32] = tat.UTC()
		}
		dbNow = nowTS.UTC()
	}
	if err := rows.Err(); err != nil {
		return p.storeUnavailable(err)
	}
	if dbNow.IsZero() {
		dbNow = time.Now().UTC()
	}

	// Evaluate all dimensions in memory using the single authoritative PostgreSQL clock_timestamp().
	var denied bool
	var maxRetry time.Duration
	var denyDim string
	var denyLimit int

	newTATs := make([]time.Time, len(resolved))
	newExpires := make([]time.Time, len(resolved))
	minRemaining := math.MaxInt
	tightestLimit := 0

	for i, rs := range resolved {
		res := evaluateGCRA(dbNow, tats[rs.hash], rs.rule)
		if !res.Allowed {
			if !denied || res.RetryAfter > maxRetry {
				denied = true
				maxRetry = res.RetryAfter
				denyDim = rs.dimension
				denyLimit = rs.rule.Burst
			}
			continue
		}
		newTATs[i] = res.NewTAT
		// Quantize expires_at upward to 5-minute boundaries so repeated updates within
		// the same window leave the indexed expires_at column unchanged, enabling
		// PostgreSQL HOT (Heap-Only Tuple) updates with FILLFACTOR=80.
		newExpires[i] = res.ExpiresAt.Truncate(5 * time.Minute).Add(5 * time.Minute)
		if res.Remaining < minRemaining {
			minRemaining = res.Remaining
			tightestLimit = rs.rule.Burst
		}
	}

	if denied {
		// Explicit rollback: zero mutations committed, zero ghost rows left behind.
		_ = tx.Rollback(opCtx)
		return outbound.RateLimitDecision{
			Allowed:    false,
			Limit:      denyLimit,
			Remaining:  0,
			RetryAfter: maxRetry,
			Dimension:  denyDim,
		}, nil
	}

	if _, err := tx.Exec(opCtx, `
		UPDATE rate_limit_buckets AS b
		SET tat = u.tat,
		    expires_at = CASE WHEN u.expires_at > b.expires_at THEN u.expires_at ELSE b.expires_at END
		FROM UNNEST($2::bytea[], $3::timestamptz[], $4::timestamptz[]) AS u(key_hash, tat, expires_at)
		WHERE b.policy = $1 AND b.key_hash = u.key_hash
	`, string(policy), keyHashes, newTATs, newExpires); err != nil {
		return p.storeUnavailable(err)
	}

	if err := tx.Commit(opCtx); err != nil {
		return p.storeUnavailable(err)
	}
	if minRemaining == math.MaxInt {
		minRemaining = 0
	}
	return outbound.RateLimitDecision{
		Allowed:   true,
		Limit:     tightestLimit,
		Remaining: minRemaining,
	}, nil
}

// Refund restores up to 1 token to each subject in a single atomic statement.
func (p *PostgresLimiter) Refund(ctx context.Context, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) error {
	resolved := p.resolveSubjects(policy, realmID, subjects)
	if len(resolved) == 0 {
		return nil
	}

	opCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	keyHashes := make([][]byte, len(resolved))
	emitMicros := make([]int64, len(resolved))
	for i, rs := range resolved {
		b := make([]byte, 32)
		copy(b, rs.hash[:])
		keyHashes[i] = b
		emitMicros[i] = max(rs.rule.EmissionInterval().Microseconds(), 1)
	}

	// Lock rows in strictly ascending key_hash order (matching Allow) to prevent deadlocks
	// when concurrent multi-dimensional Allow and Refund statements touch the same buckets.
	_, err := p.pool.Exec(opCtx, `
		WITH locked AS (
			SELECT policy, key_hash
			FROM rate_limit_buckets
			WHERE policy = $1 AND key_hash = ANY($2::bytea[])
			ORDER BY key_hash
			FOR UPDATE
		)
		UPDATE rate_limit_buckets AS b
		SET tat = GREATEST(clock_timestamp(), b.tat - (u.emit_us * interval '1 microsecond'))
		FROM locked AS l
		JOIN UNNEST($2::bytea[], $3::bigint[]) AS u(key_hash, emit_us)
		  ON u.key_hash = l.key_hash
		WHERE b.policy = l.policy AND b.key_hash = l.key_hash
	`, string(policy), keyHashes, emitMicros)
	if err != nil {
		if p.observer != nil {
			p.observer.ObserveStoreError("postgres", "refund_error")
		}
		return fmt.Errorf("%w: %v", outbound.ErrRateLimitUnavailable, err)
	}
	return nil
}

func (p *PostgresLimiter) storeUnavailable(err error) (outbound.RateLimitDecision, error) {
	if p.observer != nil {
		p.observer.ObserveStoreError("postgres", "fail_closed")
	}
	return outbound.RateLimitDecision{}, fmt.Errorf("%w: %v", outbound.ErrRateLimitUnavailable, err)
}
