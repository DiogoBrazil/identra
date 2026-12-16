package ratelimit

import (
	"context"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

func testCatalogSingle(pol outbound.RateLimitPolicy, rules map[string]Rule) Catalog {
	return Catalog{
		Policies: map[outbound.RateLimitPolicy]PolicySpec{
			pol: {Scope: ScopeLocal, Rules: rules},
		},
	}
}

func TestMemoryLimiter_TokenBucketGradualRefillAndRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyOIDCToken, map[string]Rule{
		outbound.DimClient: {Rate: rate.Limit(10.0 / 60.0), Burst: 10}, // 1 token every 6s, burst 10
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewMemoryLimiter: %v", err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()
	sub := outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: "client-a"}

	// Initial burst of 10 succeeds immediately.
	for i := range 10 {
		dec, err := ml.Allow(ctx, outbound.PolicyOIDCToken, realm, sub)
		if err != nil || !dec.Allowed {
			t.Fatalf("burst %d denied unexpectedly: dec=%+v err=%v", i+1, dec, err)
		}
	}
	// 11th is denied with RetryAfter ≈ 6s.
	dec, err := ml.Allow(ctx, outbound.PolicyOIDCToken, realm, sub)
	if err != nil || dec.Allowed {
		t.Fatalf("expected 11th attempt denied, got %+v err=%v", dec, err)
	}
	if dec.RetryAfter < 5*time.Second || dec.RetryAfter > 7*time.Second {
		t.Fatalf("expected RetryAfter ~6s, got %v", dec.RetryAfter)
	}

	// Token Bucket gradual refill: after 6s, exactly 1 token is available (not stalled for 60s!).
	now = now.Add(6 * time.Second)
	dec, _ = ml.Allow(ctx, outbound.PolicyOIDCToken, realm, sub)
	if !dec.Allowed {
		t.Fatalf("expected 1 token refilled after 6s, got %+v", dec)
	}
	dec, _ = ml.Allow(ctx, outbound.PolicyOIDCToken, realm, sub)
	if dec.Allowed {
		t.Fatal("expected 2nd request at t+6s to be denied")
	}

	// After 30s more (5 tokens), exactly 5 requests succeed.
	now = now.Add(30 * time.Second)
	allowed := 0
	for range 8 {
		d, _ := ml.Allow(ctx, outbound.PolicyOIDCToken, realm, sub)
		if d.Allowed {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("expected 5 tokens refilled after 30s, got %d", allowed)
	}
}

func TestMemoryLimiter_MultiDimAtomicity_ZeroGhostBuckets_AndNoTokenLeak(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimIPID: {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
		outbound.DimID:   {Rate: rate.Limit(1.0 / 60.0), Burst: 2}, // tighter so it denies first
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()

	// Spend the 2 tokens on DimID from IP1.
	for range 2 {
		dec, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: "198.51.100.1|alice"},
			outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "alice"},
		)
		if !dec.Allowed {
			t.Fatal("expected initial attempts allowed")
		}
	}
	beforeBuckets := ml.ActiveBuckets()
	// Now try 50 denied requests from 50 DIFFERENT IPs against already-blocked "alice".
	// Must NOT create any ghost buckets for those 50 IPs!
	for i := range 50 {
		dec, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: fmt.Sprintf("198.51.100.%d|alice", i+10)},
			outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "alice"},
		)
		if dec.Allowed {
			t.Fatalf("expected denial on already-blocked id at i=%d", i)
		}
		if dec.Dimension != outbound.DimID {
			t.Fatalf("expected denying dimension %q, got %q", outbound.DimID, dec.Dimension)
		}
	}
	if got := ml.ActiveBuckets(); got != beforeBuckets {
		t.Fatalf("ghost buckets created on denied requests: before=%d after=%d", beforeBuckets, got)
	}

	// Verify atomic non-consumption: DimIPID for IP1 only spent 2 tokens (not leaked on denied calls).
	// Advance 2 minutes -> DimID gets 2 tokens, DimIPID gets 2 tokens (total 5) -> 2 more succeed.
	now = now.Add(2 * time.Minute)
	okCount := 0
	for range 5 {
		d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: "198.51.100.1|alice"},
			outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "alice"},
		)
		if d.Allowed {
			okCount++
		}
	}
	if okCount != 2 {
		t.Fatalf("expected 2 allowed after 2m refill, got %d", okCount)
	}
}

func TestMemoryLimiter_MultiDimConcurrentAtomicity_RaceFree(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimIPID: {Rate: rate.Limit(1.0 / 300.0), Burst: 50},
		outbound.DimID:   {Rate: rate.Limit(1.0 / 300.0), Burst: 8},
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()

	const workers = 100
	var allowed, denied atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			dec, err := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
				outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: fmt.Sprintf("203.0.113.%d|target", id%3)},
				outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "target"},
			)
			if err != nil {
				t.Errorf("unexpected err: %v", err)
				return
			}
			if dec.Allowed {
				allowed.Add(1)
			} else {
				denied.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if allowed.Load() != 8 || denied.Load() != 92 {
		t.Fatalf("expected exactly 8 allowed / 92 denied, got %d / %d", allowed.Load(), denied.Load())
	}
}

func TestMemoryLimiter_PenaltyAwareEviction_DefeatsCacheEvictionBypass(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimID: {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
	})
	// Small maxBuckets (1024 -> 16 per shard) to trigger heavy shard pressure deterministically.
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, MaxBuckets: 1024, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()
	target := outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "victim@example.com"}

	// Attacker exhausts target's 5 tokens at t=0.
	for range 5 {
		d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, target)
		if !d.Allowed {
			t.Fatal("initial 5 should be allowed")
		}
	}
	if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, target); d.Allowed {
		t.Fatal("6th must be denied")
	}

	// Attacker floods 5,000 distinct 1-hit spray keys 1s later trying to evict target's blocked bucket!
	now = now.Add(time.Second)
	for i := range 5000 {
		now = now.Add(time.Microsecond)
		_, _ = ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "spray-" + strconv.Itoa(i)},
		)
	}

	// Target MUST STILL BE BLOCKED (penalty-aware eviction preserves blocked buckets over 1-hit spray keys).
	if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, target); d.Allowed {
		t.Fatal("Cache Eviction Bypass occurred: actively blocked bucket was evicted by 1-hit spray flood")
	}
	// Memory stayed bounded near cap.
	if got := ml.ActiveBuckets(); got > 1024+numShards {
		t.Fatalf("active buckets exceeded cap: %d", got)
	}
}

func TestMemoryLimiter_ExtremeSaturationNeverResetsBlockedBuckets(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimIPID: {Rate: rate.Limit(1.0 / 60.0), Burst: 2},
		outbound.DimID:   {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
	})
	// maxBuckets = 1024 -> maxPerShard = 16.
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, MaxBuckets: 1024, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()

	// Find 17 distinct keys that hash into the exact same shard (shard 0).
	var sameShardKeys []string
	for i := 0; len(sameShardKeys) < 17; i++ {
		k := fmt.Sprintf("sat-key-%d", i)
		h := ml.hasher.Hash(outbound.PolicyAuthLoginFail, realm, outbound.DimIPID, k)
		if int(h[0]&(numShards-1)) == 0 {
			sameShardKeys = append(sameShardKeys, k)
		}
	}

	// Exhaust ALL 16 slots in shard 0 so 100% of shard 0 is actively blocked (TokensAt < 1.0).
	for _, k := range sameShardKeys[:16] {
		for range 2 {
			d, err := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
				outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: k},
			)
			if err != nil || !d.Allowed {
				t.Fatalf("exhaust %s: dec=%+v err=%v", k, d, err)
			}
		}
		if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: k},
		); d.Allowed {
			t.Fatalf("key %s should now be blocked", k)
		}
	}

	// Attempt to insert key #17 into 100%-blocked shard 0 along with a fresh DimID on another shard.
	// Must shed key #17 with RetryAfter > 0, keep ALL 16 blocked buckets intact, and NOT consume DimID!
	otherDim := outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "innocent-dim"}
	dec17, err := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
		outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: sameShardKeys[16]},
		otherDim,
	)
	if err != nil || dec17.Allowed {
		t.Fatalf("expected new key #17 shed on 100%%-blocked shard, got dec=%+v err=%v", dec17, err)
	}
	if dec17.RetryAfter <= 0 {
		t.Fatalf("expected positive RetryAfter on shard saturation, got %v", dec17.RetryAfter)
	}

	// Verify ZERO of the 16 blocked keys were evicted/reset!
	for _, k := range sameShardKeys[:16] {
		if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: k},
		); d.Allowed {
			t.Fatalf("blocked key %s was prematurely reset under extreme saturation!", k)
		}
	}

	// Verify multi-dimension atomicity: otherDim still has its full burst of 5 untouched!
	for i := range 5 {
		if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, otherDim); !d.Allowed {
			t.Fatalf("otherDim leaked token during saturation rejection (attempt %d)", i+1)
		}
	}

	// Advance 60s so blocked entries recover >= 1.0 token -> Tier 2 reclaims space and key #17 succeeds!
	now = now.Add(60 * time.Second)
	dec17After, err := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm,
		outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: sameShardKeys[16]},
	)
	if err != nil || !dec17After.Allowed {
		t.Fatalf("expected key #17 admitted once shard entries recovered, got dec=%+v err=%v", dec17After, err)
	}
}

func TestRateLimitLease_IdempotentConcurrentAndNilSafe(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimID: {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()
	sub := outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "lease-user"}

	// Consume 3 tokens (real failures -> no refund), leaving 2 tokens.
	for range 3 {
		d, err := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub)
		if err != nil || !d.Allowed {
			t.Fatal("initial failures should be allowed")
		}
	}
	// Acquire 1 refundable lease -> 1 token left.
	dec, lease, err := outbound.AcquireRateLimit(ctx, ml, outbound.PolicyAuthLoginFail, realm, sub)
	if err != nil || !dec.Allowed || lease == nil {
		t.Fatalf("expected acquired lease, dec=%+v lease=%v err=%v", dec, lease, err)
	}

	// Hammer lease.Refund(ctx) from 50 concurrent goroutines -> MUST refund AT MOST 1 token!
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := lease.Refund(ctx); err != nil {
				t.Errorf("Refund error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	// Exactly 2 tokens must remain (3 failures preserved, 1 lease refunded once).
	allowed := 0
	for range 5 {
		d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub)
		if d.Allowed {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("duplicate concurrent lease.Refund restored extra tokens: expected 2 remaining, got %d", allowed)
	}

	// Denied AcquireRateLimit returns nil lease; calling Refund on nil lease is a safe no-op and never unblocks.
	deniedDec, nilLease, err := outbound.AcquireRateLimit(ctx, ml, outbound.PolicyAuthLoginFail, realm, sub)
	if err != nil || deniedDec.Allowed || nilLease != nil {
		t.Fatalf("expected denied nil lease, got dec=%+v lease=%v err=%v", deniedDec, nilLease, err)
	}
	if err := nilLease.Refund(ctx); err != nil {
		t.Fatalf("nil lease Refund error: %v", err)
	}
	if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub); d.Allowed {
		t.Fatal("nil lease Refund must never unblock an exhausted bucket")
	}
}

func TestMemoryLimiter_RefundNonTerminatingRateNoUnderflow(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimID: {Rate: rate.Limit(1.0 / 7.0), Burst: 3},
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()
	sub := outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "non-terminating"}

	for range 3 {
		if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub); !d.Allowed {
			t.Fatal("expected initial burst allowed")
		}
	}
	if err := ml.Refund(ctx, outbound.PolicyAuthLoginFail, realm, sub); err != nil {
		t.Fatal(err)
	}
	// Bucket at 0.0 + 1.0 refunded must allow 1 request immediately without float truncation underflow.
	if d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub); !d.Allowed {
		t.Fatalf("expected refunded token immediately usable (no float underflow), got %+v", d)
	}
}

func TestMemoryLimiter_RefundPreservesFractionalRefill(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginFail, map[string]Rule{
		outbound.DimID: {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()
	sub := outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "alice"}

	// Spend 3 tokens -> 2.0 left.
	for range 3 {
		_, _ = ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub)
	}
	// Advance 30s -> 2.5 tokens left. Refund 1 -> 3.5 tokens left.
	now = now.Add(30 * time.Second)
	if err := ml.Refund(ctx, outbound.PolicyAuthLoginFail, realm, sub); err != nil {
		t.Fatalf("Refund: %v", err)
	}
	// Should allow 3 immediately, then deny 4th with RetryAfter ~30s (preserving the 0.5 fractional token!).
	for range 3 {
		d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub)
		if !d.Allowed {
			t.Fatal("expected 3 allowed after refund")
		}
	}
	d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginFail, realm, sub)
	if d.Allowed {
		t.Fatal("expected 4th denied")
	}
	if d.RetryAfter < 29*time.Second || d.RetryAfter > 31*time.Second {
		t.Fatalf("expected ~30s RetryAfter preserving fractional progress, got %v", d.RetryAfter)
	}
}

func TestMemoryLimiter_IPv6PrefixAggregationAndRealmIsolation(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyAuthLoginVolume, map[string]Rule{
		outbound.DimIPPrefix: {Rate: rate.Limit(1.0 / 60.0), Burst: 3},
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realmA := uuid.NewV7()
	realmB := uuid.NewV7()

	// 3 distinct IPv6 addresses inside the SAME /64 share one bucket in realmA.
	for i := range 3 {
		d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginVolume, realmA,
			outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: fmt.Sprintf("2001:db8:abcd:1::%x", i+1)},
		)
		if !d.Allowed {
			t.Fatalf("attempt %d should pass", i+1)
		}
	}
	d, _ := ml.Allow(ctx, outbound.PolicyAuthLoginVolume, realmA,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: "2001:db8:abcd:1::ffff"},
	)
	if d.Allowed {
		t.Fatal("4th IPv6 address in same /64 must be denied")
	}

	// Realm B with the exact same IPv6 /64 is completely isolated!
	dB, _ := ml.Allow(ctx, outbound.PolicyAuthLoginVolume, realmB,
		outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: "2001:db8:abcd:1::1"},
	)
	if !dB.Allowed {
		t.Fatal("realm B must be completely isolated from realm A")
	}
}

func TestEquivalence_MemoryTokenBucket_Vs_PostgresGCRA(t *testing.T) {
	// Proves behavioral equivalence between golang.org/x/time/rate (MemoryLimiter)
	// and GCRA (PostgresLimiter) across bursts, denials, partial refills, and refunds.
	rule := Rule{Rate: rate.Limit(1.0 / 60.0), Burst: 5}
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)

	cat := testCatalogSingle(outbound.PolicyAuthMFAVerify, map[string]Rule{outbound.DimUser: rule})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()
	sub := outbound.RateLimitSubject{Dimension: outbound.DimUser, Key: "user-eq"}

	var tat time.Time // zero = fresh full bucket

	steps := []struct {
		advance time.Duration
		refund  bool
	}{
		{0, false}, {0, false}, {0, false}, {0, false}, {0, false}, // burst 1..5 -> allowed
		{0, false},                 // 6th -> denied (RetryAfter 60s)
		{25 * time.Second, false},  // still denied (RetryAfter 35s)
		{35 * time.Second, false},  // t+60s -> allowed!
		{0, false},                 // denied (RetryAfter 60s)
		{10 * time.Second, true},   // refund 1 token -> 1 token available!
		{0, false},                 // allowed!
		{0, false},                 // denied (RetryAfter ~50s)
		{5 * time.Minute, false},   // full recovery -> allowed with remaining=4
	}

	for i, st := range steps {
		now = now.Add(st.advance)
		if st.refund {
			if err := ml.Refund(ctx, outbound.PolicyAuthMFAVerify, realm, sub); err != nil {
				t.Fatalf("step %d refund: %v", i, err)
			}
			tat = refundGCRA(now, tat, rule)
			continue
		}
		memDec, err := ml.Allow(ctx, outbound.PolicyAuthMFAVerify, realm, sub)
		if err != nil {
			t.Fatalf("step %d mem allow: %v", i, err)
		}
		pgRes := evaluateGCRA(now, tat, rule)
		if pgRes.Allowed {
			tat = pgRes.NewTAT
		}
		if memDec.Allowed != pgRes.Allowed {
			t.Fatalf("step %d mismatch Allowed: mem=%v gcra=%v", i, memDec.Allowed, pgRes.Allowed)
		}
		if !memDec.Allowed {
			diff := math.Abs(memDec.RetryAfter.Seconds() - pgRes.RetryAfter.Seconds())
			if diff > 0.05 {
				t.Fatalf("step %d mismatch RetryAfter: mem=%v gcra=%v", i, memDec.RetryAfter, pgRes.RetryAfter)
			}
		} else if memDec.Remaining != pgRes.Remaining {
			t.Fatalf("step %d mismatch Remaining: mem=%d gcra=%d", i, memDec.Remaining, pgRes.Remaining)
		}
	}
}

func TestKeyHasher_HMACKeyedAndNonPII(t *testing.T) {
	h1 := NewKeyHasher([]byte("master-key-one-0123456789abcdef0123456789"))
	h2 := NewKeyHasher([]byte("master-key-two-0123456789abcdef0123456789"))
	realm := uuid.NewV7()

	k1 := h1.HashHex(outbound.PolicyAuthLoginFail, realm, outbound.DimID, "52998224725")
	k2 := h2.HashHex(outbound.PolicyAuthLoginFail, realm, outbound.DimID, "52998224725")
	if k1 == k2 {
		t.Fatal("different master keys must produce distinct HMAC-SHA256 digests")
	}
	if strings.Contains(k1, "52998224725") || len(k1) != 64 {
		t.Fatalf("expected opaque 64-hex HMAC digest, got %q", k1)
	}
}

func TestMemoryLimiter_JanitorEvictsIdleBuckets(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	cat := testCatalogSingle(outbound.PolicyOIDCToken, map[string]Rule{
		outbound.DimClient: {Rate: rate.Limit(10), Burst: 10},
	})
	ml, err := NewMemoryLimiter(MemoryOptions{Catalog: cat, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	realm := uuid.NewV7()
	for i := range 200 {
		_, _ = ml.Allow(context.Background(), outbound.PolicyOIDCToken, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: "c-" + strconv.Itoa(i)},
		)
	}
	if ml.ActiveBuckets() != 200 {
		t.Fatalf("expected 200 active buckets, got %d", ml.ActiveBuckets())
	}
	// Advance past idleTTL and run 16 sweep steps (16 * 4 = 64 shards).
	now = now.Add(5 * time.Minute)
	for range numShards / janitorShardsStep {
		ml.SweepStep()
	}
	if ml.ActiveBuckets() != 0 {
		t.Fatalf("expected janitor to reclaim all idle buckets, remaining=%d", ml.ActiveBuckets())
	}
}

func BenchmarkMemoryLimiterAllow_SingleKey(b *testing.B) {
	ml, _ := NewMemoryLimiter(MemoryOptions{})
	ctx := context.Background()
	realm := uuid.NewV7()
	sub := outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: "bench-client"}
	b.ResetTimer()
	for range b.N {
		_, _ = ml.Allow(ctx, outbound.PolicyOIDCIntrospect, realm, sub)
	}
}

func BenchmarkMemoryLimiterAllow_Parallel64Shards(b *testing.B) {
	ml, _ := NewMemoryLimiter(MemoryOptions{})
	ctx := context.Background()
	realm := uuid.NewV7()
	var counter atomic.Uint64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := counter.Add(1) % 4096
			_, _ = ml.Allow(ctx, outbound.PolicyOIDCIntrospect, realm,
				outbound.RateLimitSubject{Dimension: outbound.DimClient, Key: "client-" + strconv.FormatUint(n, 10)},
			)
		}
	})
}

func TestMemoryLimiter_HeapFootprintAtMaxCapacity(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	const maxBuckets = 65536
	ml, err := NewMemoryLimiter(MemoryOptions{MaxBuckets: maxBuckets, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	realm := uuid.NewV7()

	// Drive 100,000 unique IPs through a 65,536-capped limiter (flood attack simulation).
	for i := range 100000 {
		_, err := ml.Allow(ctx, outbound.PolicyPublicRead, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255)},
		)
		if err != nil {
			t.Fatalf("Allow(%d): %v", i, err)
		}
	}

	active := ml.ActiveBuckets()
	if active > maxBuckets {
		t.Fatalf("active buckets exceeded cap: got %d > %d", active, maxBuckets)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	var deltaBytes uint64
	if after.HeapAlloc > before.HeapAlloc {
		deltaBytes = after.HeapAlloc - before.HeapAlloc
	}
	deltaMiB := float64(deltaBytes) / (1024 * 1024)
	t.Logf("MemoryLimiter @ %d active buckets (after 100,000 unique keys): HeapAlloc delta = %.2f MiB (%.0f bytes/bucket)",
		active, deltaMiB, float64(deltaBytes)/float64(active))
	if deltaMiB > 64.0 {
		t.Fatalf("unexpectedly high memory footprint at %d buckets: %.2f MiB", active, deltaMiB)
	}
	runtime.KeepAlive(ml)
}

func BenchmarkMemoryLimiterEviction_65536Keys(b *testing.B) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	ml, _ := NewMemoryLimiter(MemoryOptions{MaxBuckets: 65536, Now: func() time.Time { return now }})
	ctx := context.Background()
	realm := uuid.NewV7()
	for i := range 65536 {
		_, _ = ml.Allow(ctx, outbound.PolicyPublicRead, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255)},
		)
	}

	latencies := make([]time.Duration, 0, b.N)
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		_, _ = ml.Allow(ctx, outbound.PolicyPublicRead, realm,
			outbound.RateLimitSubject{Dimension: outbound.DimIPPrefix, Key: fmt.Sprintf("198.51.%d.%d", (i>>8)&255, i&255)},
		)
		latencies = append(latencies, time.Since(start))
	}
	b.StopTimer()
	slices.Sort(latencies)
	if n := len(latencies); n > 0 {
		pct := func(p int) float64 {
			idx := max((n*p+99)/100-1, 0)
			return float64(latencies[idx].Nanoseconds()) / 1000.0
		}
		b.ReportMetric(pct(50), "p50_us")
		b.ReportMetric(pct(95), "p95_us")
		b.ReportMetric(pct(99), "p99_us")
	}
	latencies = nil
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	b.ReportMetric(float64(m.HeapAlloc)/(1024*1024), "heap_MiB")
	runtime.KeepAlive(ml)
}
