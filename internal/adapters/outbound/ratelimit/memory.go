package ratelimit

import (
	"context"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

const (
	numShards          = 64
	defaultMaxBuckets  = 65536
	minIdleTTL         = 2 * time.Minute
	janitorShardsStep  = 4
	defaultJanitorTick = 15 * time.Second
)

// EvictionReason classifies why an in-memory bucket was removed or rejected under cap.
type EvictionReason string

const (
	EvictionExpired      EvictionReason = "expired"
	EvictionSoftPressure EvictionReason = "soft_pressure"
	EvictionHardCap      EvictionReason = "hard_cap"
)

// Observer receives low-cardinality telemetry events from rate limiters.
type Observer interface {
	ObserveDecision(policy outbound.RateLimitPolicy, allowed bool, dimension, store string, dur time.Duration)
	ObserveActiveBuckets(store string, count int64)
	ObserveEvictions(reason EvictionReason, count int64)
	ObserveStoreError(store, action string)
}

type bucketEntry struct {
	limiter  *rate.Limiter
	rule     Rule
	lastSeen time.Time
	idleTTL  time.Duration
}

type limiterShard struct {
	mu      sync.Mutex
	entries map[[32]byte]*bucketEntry
}

// MemoryLimiter is a 64-shard in-memory Token Bucket limiter built on golang.org/x/time/rate.
// Multi-dimension evaluations acquire shard locks in strictly ascending index order, providing
// exact cross-dimension atomicity with zero deadlocks, zero ghost buckets, and penalty-aware
// admission control that never evicts actively blocked buckets.
type MemoryLimiter struct {
	catalog       Catalog
	hasher        *KeyHasher
	shards        [numShards]limiterShard
	maxPerShard   int
	now           func() time.Time
	observer      Observer
	activeCount   atomic.Int64
	janitorCursor atomic.Uint32
}

// MemoryOptions configures MemoryLimiter construction.
type MemoryOptions struct {
	Catalog    Catalog
	Hasher     *KeyHasher
	MaxBuckets int
	Observer   Observer
	Now        func() time.Time
}

// NewMemoryLimiter constructs a validated sharded in-memory Token Bucket limiter.
func NewMemoryLimiter(opts MemoryOptions) (*MemoryLimiter, error) {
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
	maxBuckets := opts.MaxBuckets
	if maxBuckets <= 0 {
		maxBuckets = defaultMaxBuckets
	}
	maxPerShard := max((maxBuckets+numShards-1)/numShards, 16)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	ml := &MemoryLimiter{
		catalog:     cat.Clone(),
		hasher:      hasher,
		maxPerShard: maxPerShard,
		now:         nowFn,
		observer:    opts.Observer,
	}
	for i := range ml.shards {
		ml.shards[i].entries = make(map[[32]byte]*bucketEntry)
	}
	return ml, nil
}

type resolvedSubject struct {
	dimension string
	mapKey    [32]byte
	shardIdx  int
	rule      Rule
}

// resolveSubjects resolves configured subjects into dst (stack-backed for the common <= 4 case),
// deduplicating identical keys and deriving shard indices directly from the uniform HMAC digest.
func (m *MemoryLimiter) resolveSubjects(policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects []outbound.RateLimitSubject, dst []resolvedSubject) []resolvedSubject {
	resolved := dst[:0]
	for _, s := range subjects {
		if s.Dimension == "" || s.Key == "" {
			continue
		}
		_, rule, ok := m.catalog.Lookup(policy, s.Dimension)
		if !ok {
			continue
		}
		mk := m.hasher.Hash(policy, realmID, s.Dimension, s.Key)
		dup := false
		for i := range resolved {
			if resolved[i].mapKey == mk {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		resolved = append(resolved, resolvedSubject{
			dimension: s.Dimension,
			mapKey:    mk,
			shardIdx:  int(mk[0] & (numShards - 1)),
			rule:      rule,
		})
	}
	return resolved
}

// Allow atomically evaluates and consumes 1 token across all resolved subjects.
// If any subject has < 1.0 token available, or if creating a new bucket would require evicting
// an actively blocked bucket on a 100%-saturated shard, zero tokens are consumed and zero new
// buckets are created.
func (m *MemoryLimiter) Allow(_ context.Context, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	var resolvedBuf [4]resolvedSubject
	resolved := m.resolveSubjects(policy, realmID, subjects, resolvedBuf[:0])
	if len(resolved) == 0 {
		return outbound.RateLimitDecision{Allowed: true}, nil
	}

	now := m.now()
	var shardBuf [4]int
	lockedShards := m.lockShardsFor(resolved, shardBuf[:0])
	defer m.unlockShards(lockedShards)

	// Phase 1: non-mutating check across all existing buckets while all relevant shards are locked.
	var denied bool
	var maxRetry time.Duration
	var denyDim string
	var denyLimit int
	missingAny := false

	for i := range resolved {
		rs := &resolved[i]
		entry, ok := m.shards[rs.shardIdx].entries[rs.mapKey]
		if !ok {
			missingAny = true
			continue
		}
		if entry.limiter.TokensAt(now) < 1.0 {
			// Exact Retry-After from golang.org/x/time/rate while holding shard lock (zero interleaving).
			res := entry.limiter.ReserveN(now, 1)
			delay := res.DelayFrom(now)
			res.CancelAt(now)
			if delay <= 0 {
				delay = rs.rule.EmissionInterval()
			}
			if !denied || delay > maxRetry {
				denied = true
				maxRetry = delay
				denyDim = rs.dimension
				denyLimit = rs.rule.Burst
			}
		}
	}

	if denied {
		return outbound.RateLimitDecision{
			Allowed:    false,
			Limit:      denyLimit,
			Remaining:  0,
			RetryAfter: maxRetry,
			Dimension:  denyDim,
		}, nil
	}

	// Phase 1b: if new buckets are needed, ensure capacity BEFORE mutating any dimension.
	// Eviction removes only fully recovered (Tier 1) and non-blocked (Tier 2) entries, NEVER
	// actively blocked buckets (TokensAt < 1.0). If a shard is 100% saturated with blocked
	// entries, shed the new admission cleanly so blocked attackers can never reset their limits.
	if missingAny {
		for _, shardIdx := range lockedShards {
			needed := 0
			var firstMissing *resolvedSubject
			shard := &m.shards[shardIdx]
			for i := range resolved {
				if resolved[i].shardIdx == shardIdx {
					if _, ok := shard.entries[resolved[i].mapKey]; !ok {
						needed++
						if firstMissing == nil {
							firstMissing = &resolved[i]
						}
					}
				}
			}
			if needed == 0 || len(shard.entries)+needed <= m.maxPerShard {
				continue
			}
			if retryAfter, ok := m.ensureShardCapacityLocked(shard, now, needed, resolved); !ok {
				if retryAfter <= 0 {
					retryAfter = firstMissing.rule.EmissionInterval()
				}
				return outbound.RateLimitDecision{
					Allowed:    false,
					Limit:      firstMissing.rule.Burst,
					Remaining:  0,
					RetryAfter: retryAfter,
					Dimension:  firstMissing.dimension,
				}, nil
			}
		}
	}

	// Phase 2: all subjects have >= 1.0 token available and shard capacity is guaranteed.
	minRemaining := math.MaxInt
	tightestLimit := 0
	for i := range resolved {
		rs := &resolved[i]
		shard := &m.shards[rs.shardIdx]
		entry, ok := shard.entries[rs.mapKey]
		if !ok {
			idleTTL := max(rs.rule.FullRecoveryDuration()*2, minIdleTTL)
			entry = &bucketEntry{
				limiter:  rate.NewLimiter(rs.rule.Rate, rs.rule.Burst),
				rule:     rs.rule,
				lastSeen: now,
				idleTTL:  idleTTL,
			}
			shard.entries[rs.mapKey] = entry
			m.activeCount.Add(1)
		}
		entry.limiter.AllowN(now, 1)
		entry.lastSeen = now
		rem := max(int(math.Floor(entry.limiter.TokensAt(now))), 0)
		if rem < minRemaining {
			minRemaining = rem
			tightestLimit = rs.rule.Burst
		}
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

// Refund restores up to 1 token to each existing bucket, preserving fractional refill progress
// using strictly public golang.org/x/time/rate methods.
func (m *MemoryLimiter) Refund(_ context.Context, policy outbound.RateLimitPolicy, realmID uuid.UUID, subjects ...outbound.RateLimitSubject) error {
	var resolvedBuf [4]resolvedSubject
	resolved := m.resolveSubjects(policy, realmID, subjects, resolvedBuf[:0])
	if len(resolved) == 0 {
		return nil
	}

	now := m.now()
	var shardBuf [4]int
	lockedShards := m.lockShardsFor(resolved, shardBuf[:0])
	defer m.unlockShards(lockedShards)

	for i := range resolved {
		rs := &resolved[i]
		entry, ok := m.shards[rs.shardIdx].entries[rs.mapKey]
		if !ok {
			continue
		}
		cur := entry.limiter.TokensAt(now)
		target := cur + 1.0
		burst := float64(rs.rule.Burst)
		if target >= burst {
			entry.limiter = rate.NewLimiter(rs.rule.Rate, rs.rule.Burst)
		} else {
			// Rebuild a fresh limiter with exact fractional token count `target` at `now`:
			// empty it at t0 = now - ceil(target/rate) so floating-point truncation can never
			// leave a refunded bucket 1ns below 1.0 token.
			refillDur := time.Duration(math.Ceil((target / float64(rs.rule.Rate)) * float64(time.Second)))
			t0 := now.Add(-refillDur)
			fresh := rate.NewLimiter(rs.rule.Rate, rs.rule.Burst)
			fresh.AllowN(t0, rs.rule.Burst)
			entry.limiter = fresh
		}
		entry.lastSeen = now
	}
	return nil
}

// ActiveBuckets returns the current count of live buckets across all shards.
func (m *MemoryLimiter) ActiveBuckets() int64 {
	return m.activeCount.Load()
}

// StartJanitor launches a single background goroutine that incrementally sweeps idle/fully-recovered
// buckets across shards until ctx is canceled.
func (m *MemoryLimiter) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultJanitorTick
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.SweepStep()
			}
		}
	}()
}

// SweepStep sweeps janitorShardsStep shards, removing fully-recovered idle buckets.
func (m *MemoryLimiter) SweepStep() int64 {
	now := m.now()
	start := int(m.janitorCursor.Add(janitorShardsStep)-janitorShardsStep) % numShards
	var removed int64
	for offset := range janitorShardsStep {
		idx := (start + offset) % numShards
		shard := &m.shards[idx]
		shard.mu.Lock()
		for k, e := range shard.entries {
			if e.limiter.TokensAt(now) >= float64(e.rule.Burst) && now.Sub(e.lastSeen) >= e.idleTTL {
				delete(shard.entries, k)
				removed++
			}
		}
		shard.mu.Unlock()
	}
	if removed > 0 {
		m.activeCount.Add(-removed)
		if m.observer != nil {
			m.observer.ObserveEvictions(EvictionExpired, removed)
		}
	}
	if m.observer != nil {
		m.observer.ObserveActiveBuckets("memory", m.activeCount.Load())
	}
	return removed
}

func keyInResolved(k [32]byte, resolved []resolvedSubject) bool {
	for i := range resolved {
		if resolved[i].mapKey == k {
			return true
		}
	}
	return false
}

// ensureShardCapacityLocked frees space for `needed` new buckets in a full shard using strict
// penalty-aware eviction:
//   Tier 1: remove all fully recovered buckets (TokensAt >= Burst) -> zero state loss.
//   Tier 2: remove up to 10% of least-penalized non-blocked buckets (TokensAt >= 1.0),
//           never evicting keys belonging to the current request or actively blocked entries.
//   Tier 3: NEVER evict actively blocked buckets (TokensAt < 1.0). If the shard still lacks
//           capacity after Tier 1 + Tier 2, reject the new admission with RetryAfter equal to
//           the shortest recovery time among blocked buckets in the shard.
func (m *MemoryLimiter) ensureShardCapacityLocked(shard *limiterShard, now time.Time, needed int, resolved []resolvedSubject) (time.Duration, bool) {
	// Tier 1: zero-loss removal of fully recovered buckets.
	var expiredRemoved int64
	for k, e := range shard.entries {
		if !keyInResolved(k, resolved) && e.limiter.TokensAt(now) >= float64(e.rule.Burst) {
			delete(shard.entries, k)
			expiredRemoved++
		}
	}
	if expiredRemoved > 0 {
		m.activeCount.Add(-expiredRemoved)
		if m.observer != nil {
			m.observer.ObserveEvictions(EvictionExpired, expiredRemoved)
		}
	}
	targetCap := min(m.maxPerShard*9/10, m.maxPerShard-needed)
	if len(shard.entries) <= targetCap {
		return 0, true
	}

	// Tier 2: evict non-blocked buckets (TokensAt >= 1.0), preferring highest remaining ratio then oldest.
	needToTarget := len(shard.entries) - targetCap
	type candidate struct {
		key      [32]byte
		ratio    float64
		lastSeen time.Time
	}
	nonBlocked := make([]candidate, 0, len(shard.entries))
	var minBlockedRetry time.Duration
	for k, e := range shard.entries {
		if keyInResolved(k, resolved) {
			continue
		}
		toks := e.limiter.TokensAt(now)
		if toks < 1.0 {
			deficit := 1.0 - toks
			if e.rule.Rate > 0 {
				wait := time.Duration(math.Ceil((deficit / float64(e.rule.Rate)) * float64(time.Second)))
				if wait > 0 && (minBlockedRetry == 0 || wait < minBlockedRetry) {
					minBlockedRetry = wait
				}
			}
			continue
		}
		nonBlocked = append(nonBlocked, candidate{
			key:      k,
			ratio:    toks / float64(e.rule.Burst),
			lastSeen: e.lastSeen,
		})
	}

	slices.SortFunc(nonBlocked, func(a, b candidate) int {
		if a.ratio != b.ratio {
			if a.ratio > b.ratio {
				return -1 // higher remaining token ratio evicted first
			}
			return 1
		}
		return a.lastSeen.Compare(b.lastSeen)
	})

	var softRemoved int64
	for i := 0; i < len(nonBlocked) && needToTarget > 0; i++ {
		delete(shard.entries, nonBlocked[i].key)
		softRemoved++
		needToTarget--
	}
	if softRemoved > 0 {
		m.activeCount.Add(-softRemoved)
		if m.observer != nil {
			m.observer.ObserveEvictions(EvictionSoftPressure, softRemoved)
		}
	}

	if len(shard.entries)+needed <= m.maxPerShard {
		return 0, true
	}

	// Tier 3: shard is 100% saturated with actively blocked buckets. Refuse to evict blocked
	// state (preventing Cache Eviction Bypass under extreme saturation) and shed new admission.
	if m.observer != nil {
		m.observer.ObserveEvictions(EvictionHardCap, 1)
	}
	return minBlockedRetry, false
}

// lockShardsFor acquires unique shard mutexes in strictly ascending index order to prevent deadlocks.
func (m *MemoryLimiter) lockShardsFor(resolved []resolvedSubject, dst []int) []int {
	indices := dst[:0]
	for i := range resolved {
		idx := resolved[i].shardIdx
		if !slices.Contains(indices, idx) {
			indices = append(indices, idx)
		}
	}
	slices.Sort(indices)
	for _, idx := range indices {
		m.shards[idx].mu.Lock()
	}
	return indices
}

func (m *MemoryLimiter) unlockShards(indices []int) {
	for i := len(indices) - 1; i >= 0; i-- {
		m.shards[indices[i]].mu.Unlock()
	}
}
