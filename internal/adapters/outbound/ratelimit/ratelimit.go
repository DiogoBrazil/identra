package ratelimit

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

var _ outbound.AuthRateLimiter = (*MultiDimRateLimiter)(nil)

const (
	defaultMaxBuckets = 50000
)

type rateBucket struct {
	timestamps []time.Time
	lastSeen   time.Time
}

// RateLimitRule defines a sliding-window allowance.
type RateLimitRule struct {
	MaxAttempts int
	Window      time.Duration
}

// MultiDimRateLimiter enforces independent sliding-window limits across IP, (realm, IP),
// and (realm, identifierHash) to mitigate brute-force and password spraying without permanent lockouts.
type MultiDimRateLimiter struct {
	mu         sync.Mutex
	ipRule     RateLimitRule
	realmIP    RateLimitRule
	account    RateLimitRule
	buckets    map[string]*rateBucket
	now        func() time.Time
	maxBuckets int
}

// NewMultiDimRateLimiter constructs a MultiDimRateLimiter with production-safe defaults.
func NewMultiDimRateLimiter(ipRule, realmIPRule, accountRule RateLimitRule) *MultiDimRateLimiter {
	if ipRule.MaxAttempts <= 0 {
		ipRule = RateLimitRule{MaxAttempts: 30, Window: 5 * time.Minute}
	}
	if realmIPRule.MaxAttempts <= 0 {
		realmIPRule = RateLimitRule{MaxAttempts: 15, Window: 5 * time.Minute}
	}
	if accountRule.MaxAttempts <= 0 {
		accountRule = RateLimitRule{MaxAttempts: 8, Window: 5 * time.Minute}
	}
	return &MultiDimRateLimiter{
		ipRule:     ipRule,
		realmIP:    realmIPRule,
		account:    accountRule,
		buckets:    make(map[string]*rateBucket),
		now:        func() time.Time { return time.Now().UTC() },
		maxBuckets: defaultMaxBuckets,
	}
}

// AllowAttempt checks and records an attempt across all configured dimensions.
// Returns true if allowed, false if any dimension's rate limit is exceeded.
func (rl *MultiDimRateLimiter) AllowAttempt(realmID uuid.UUID, clientIP, identifier string) bool {
	if rl == nil {
		return true
	}
	now := rl.now()

	keys := make([]struct {
		key  string
		rule RateLimitRule
	}, 0, 3)

	if clientIP != "" {
		keys = append(keys,
			struct {
				key  string
				rule RateLimitRule
			}{key: "ip:" + clientIP, rule: rl.ipRule},
			struct {
				key  string
				rule RateLimitRule
			}{key: "rip:" + realmID.String() + ":" + clientIP, rule: rl.realmIP},
		)
	}
	if identifier != "" {
		sum := sha256.Sum256([]byte(identifier))
		keys = append(keys, struct {
			key  string
			rule RateLimitRule
		}{key: "acct:" + realmID.String() + ":" + hex.EncodeToString(sum[:16]), rule: rl.account})
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.buckets) > rl.maxBuckets {
		rl.pruneExpiredLocked(now)
		// Still full of live buckets (a flood of distinct IPs or identifiers): drop the least recently
		// seen down to 90% of the cap, so memory stays bounded and the next inserts skip this scan.
		if len(rl.buckets) > rl.maxBuckets {
			rl.evictOldestLocked(len(rl.buckets) - rl.maxBuckets*9/10)
		}
	}

	// First check all dimensions without mutating, so a blocked request doesn't penalize unrelated buckets needlessly
	// OR wait: recording failed/blocked attempts against IP helps deter sustained floods, while keeping account soft-limited.
	for _, item := range keys {
		b := rl.getOrCreateLocked(item.key, now)
		pruneBucket(b, now, item.rule.Window)
		if len(b.timestamps) >= item.rule.MaxAttempts {
			return false
		}
	}

	for _, item := range keys {
		b := rl.buckets[item.key]
		b.timestamps = append(b.timestamps, now)
		b.lastSeen = now
	}
	return true
}

func (rl *MultiDimRateLimiter) getOrCreateLocked(key string, now time.Time) *rateBucket {
	b, ok := rl.buckets[key]
	if !ok {
		b = &rateBucket{lastSeen: now}
		rl.buckets[key] = b
	}
	return b
}

func pruneBucket(b *rateBucket, now time.Time, window time.Duration) {
	cutoff := now.Add(-window)
	idx := 0
	for idx < len(b.timestamps) && b.timestamps[idx].Before(cutoff) {
		idx++
	}
	if idx > 0 {
		b.timestamps = append(b.timestamps[:0], b.timestamps[idx:]...)
	}
}

// evictOldestLocked removes the n buckets seen least recently.
func (rl *MultiDimRateLimiter) evictOldestLocked(n int) {
	if n <= 0 {
		return
	}
	type entry struct {
		key      string
		lastSeen time.Time
	}
	entries := make([]entry, 0, len(rl.buckets))
	for k, b := range rl.buckets {
		entries = append(entries, entry{k, b.lastSeen})
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.lastSeen.Compare(b.lastSeen) })
	for _, e := range entries[:min(n, len(entries))] {
		delete(rl.buckets, e.key)
	}
}

func (rl *MultiDimRateLimiter) pruneExpiredLocked(now time.Time) {
	maxWin := max(rl.ipRule.Window, max(rl.realmIP.Window, rl.account.Window))
	cutoff := now.Add(-maxWin)
	for k, b := range rl.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(rl.buckets, k)
		}
	}
}
