package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	maintenanceusecase "github.com/DiogoBrazil/identra/internal/application/usecase/maintenance"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// TestPostgreSQL19RateLimitMultiInstanceAtomicityAndCleanup verifies:
// 1. Two independent PostgresLimiter instances share exact global budgets (zero 2x multiplication).
// 2. Multi-dimensional ACID rollback: when D2 rejects, D1 does NOT consume a token and no ghost rows remain.
// 3. Refund restores capacity cleanly after valid login.
// 4. Maintenance janitor removes expired rate_limit_buckets rows.
// 5. Fail-closed ErrRateLimitUnavailable when DB context/pool fails.
func TestPostgreSQL19RateLimitMultiInstanceAtomicityAndCleanup(t *testing.T) {
	f := newLifecycleFixture(t, cliententity.DefaultSettings(), realmentity.DefaultSettings(), "rl-pg")
	realmID := f.realms["rl-pg"].realm.ID

	cat := ratelimit.DefaultCatalog()
	cat.Policies[outbound.PolicyAuthLoginFail] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeGlobal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPID: {Rate: rate.Limit(1.0 / 300.0), Burst: 5},
			outbound.DimID:   {Rate: rate.Limit(1.0 / 300.0), Burst: 3},
		},
	}
	masterKey := []byte("ABCDEF0123456789ABCDEF0123456789")
	hasher := ratelimit.NewKeyHasher(masterKey)

	// Two separate instances simulating identra-1 and identra-2 behind Caddy round_robin.
	inst1, err := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{Pool: f.pool, Catalog: cat, Hasher: hasher})
	if err != nil {
		t.Fatal(err)
	}
	inst2, err := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{Pool: f.pool, Catalog: cat, Hasher: hasher})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent multi-instance enforcement: 20 goroutines split across inst1 & inst2 against DimID burst=3.
	var allowed, denied atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 20 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			lim := inst1
			if idx%2 == 1 {
				lim = inst2
			}
			dec, err := lim.Allow(f.ctx, outbound.PolicyAuthLoginFail, realmID,
				outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: fmt.Sprintf("203.0.113.%d|target@rl.test", idx%4)},
				outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "target@rl.test"},
			)
			if err != nil {
				t.Errorf("Allow error: %v", err)
				return
			}
			if dec.Allowed {
				allowed.Add(1)
			} else {
				denied.Add(1)
				if dec.RetryAfter <= 0 {
					t.Errorf("expected positive RetryAfter on deny, got %v", dec.RetryAfter)
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if allowed.Load() != 3 || denied.Load() != 17 {
		t.Fatalf("multi-instance global limit violated: expected 3 allowed / 17 denied, got %d / %d", allowed.Load(), denied.Load())
	}

	// 1b. Verify table is conventional LOGGED (relpersistence = 'p') and runtime grants work.
	var relPersistence string
	if err := f.pool.QueryRow(f.ctx, `SELECT relpersistence::text FROM pg_class WHERE relname = 'rate_limit_buckets'`).Scan(&relPersistence); err != nil {
		t.Fatalf("query relpersistence: %v", err)
	}
	if relPersistence != "p" {
		t.Fatalf("expected rate_limit_buckets to be permanent LOGGED table ('p'), got %q", relPersistence)
	}

	// 1c. Multi-dimensional ACID rollback: when D2 (DimID) is exhausted, passing a brand-new D1 (DimIPID)
	// must reject and rollback cleanly — leaving ZERO ghost row and preserving D1's full burst=5.
	var rowsBefore int
	if err := f.pool.QueryRow(f.ctx, `SELECT COUNT(*) FROM rate_limit_buckets`).Scan(&rowsBefore); err != nil {
		t.Fatalf("count before rollback check: %v", err)
	}
	decRollback, err := inst1.Allow(f.ctx, outbound.PolicyAuthLoginFail, realmID,
		outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: "203.0.113.250|target@rl.test"},
		outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "target@rl.test"},
	)
	if err != nil {
		t.Fatalf("Allow rollback check error: %v", err)
	}
	if decRollback.Allowed {
		t.Fatal("expected deny because DimID is exhausted")
	}
	var rowsAfter int
	if err := f.pool.QueryRow(f.ctx, `SELECT COUNT(*) FROM rate_limit_buckets`).Scan(&rowsAfter); err != nil {
		t.Fatalf("count after rollback check: %v", err)
	}
	if rowsAfter != rowsBefore {
		t.Fatalf("multi-dimensional rollback leaked ghost row: before=%d after=%d", rowsBefore, rowsAfter)
	}
	// Verify D1 still has its full burst of 5 untouched.
	for i := range 5 {
		d, err := inst2.Allow(f.ctx, outbound.PolicyAuthLoginFail, realmID,
			outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: "203.0.113.250|target@rl.test"},
		)
		if err != nil || !d.Allowed {
			t.Fatalf("D1 should still have full burst=5 after rollback (failed at attempt %d): dec=%+v err=%v", i+1, d, err)
		}
	}

	// 2. Refund restores 1 token on target@rl.test so 1 more attempt succeeds across instances.
	if err := inst2.Refund(f.ctx, outbound.PolicyAuthLoginFail, realmID,
		outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "target@rl.test"},
	); err != nil {
		t.Fatalf("Refund: %v", err)
	}
	dec, err := inst1.Allow(f.ctx, outbound.PolicyAuthLoginFail, realmID,
		outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "target@rl.test"},
	)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected 1 allowed after Refund across instances, got dec=%+v err=%v", dec, err)
	}

	// 2b. Concurrent multi-dimensional Allow + Refund stress test across both instances:
	// verifies zero PostgreSQL deadlocks (40P01) due to consistent ORDER BY key_hash FOR UPDATE
	// locking and strict at-most-once RateLimitLease idempotency.
	catStress := ratelimit.DefaultCatalog()
	catStress.Policies[outbound.PolicyAuthLoginFail] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeGlobal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPID: {Rate: rate.Limit(1.0 / 300.0), Burst: 50},
			outbound.DimID:   {Rate: rate.Limit(1.0 / 300.0), Burst: 50},
		},
	}
	s1, err := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{Pool: f.pool, Catalog: catStress, Hasher: hasher, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{Pool: f.pool, Catalog: catStress, Hasher: hasher, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	stressSubs := []outbound.RateLimitSubject{
		{Dimension: outbound.DimIPID, Key: "198.51.100.99|refund-stress@rl.test"},
		{Dimension: outbound.DimID, Key: "refund-stress@rl.test"},
	}
	// Run 24 concurrent workers: 12 acquire+double-refund (net cost 0 each), 12 acquire without refund (net cost 1 each).
	var stressWG sync.WaitGroup
	stressStart := make(chan struct{})
	for i := range 24 {
		stressWG.Add(1)
		go func(idx int) {
			defer stressWG.Done()
			<-stressStart
			lim := s1
			if idx%2 == 1 {
				lim = s2
			}
			dec, lease, err := outbound.AcquireRateLimit(f.ctx, lim, outbound.PolicyAuthLoginFail, realmID, stressSubs...)
			if err != nil {
				t.Errorf("concurrent Allow error (deadlock?): %v", err)
				return
			}
			if !dec.Allowed {
				t.Errorf("concurrent Allow unexpectedly denied (idx=%d)", idx)
				return
			}
			if idx%2 == 0 {
				// Deliberately call Refund twice to assert at-most-once semantics against PostgreSQL.
				if err := lease.Refund(f.ctx); err != nil {
					t.Errorf("first Refund error: %v", err)
				}
				if err := lease.Refund(f.ctx); err != nil {
					t.Errorf("duplicate Refund error: %v", err)
				}
			}
		}(i)
	}
	close(stressStart)
	stressWG.Wait()
	// Out of burst=50, exactly 12 non-refunded tokens should remain consumed -> 38 left.
	remCount := 0
	for range 45 {
		d, err := s1.Allow(f.ctx, outbound.PolicyAuthLoginFail, realmID, stressSubs...)
		if err != nil {
			t.Fatalf("post-stress Allow: %v", err)
		}
		if d.Allowed {
			remCount++
		}
	}
	if remCount != 38 {
		t.Fatalf("concurrent Allow+Refund accounting mismatch: expected 38 remaining (50 - 12), got %d", remCount)
	}

	// 3. Maintenance janitor removes expired rate_limit_buckets rows.
	if _, err := f.pool.Exec(f.ctx, `UPDATE rate_limit_buckets SET expires_at = NOW() - interval '10 minutes'`); err != nil {
		t.Fatalf("expire buckets: %v", err)
	}
	janitor := maintenanceusecase.NewService(postgres.NewMaintenanceRepository(f.pool))
	if _, err := janitor.RunOnce(f.ctx); err != nil {
		t.Fatalf("janitor RunOnce: %v", err)
	}
	var remaining int
	if err := f.pool.QueryRow(f.ctx, `SELECT COUNT(*) FROM rate_limit_buckets`).Scan(&remaining); err != nil {
		t.Fatalf("count buckets: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("expected janitor to purge expired rate_limit_buckets, remaining=%d", remaining)
	}

	// 4. Fail-closed on canceled/unavailable DB context returns ErrRateLimitUnavailable.
	canceledCtx, cancel := context.WithCancel(f.ctx)
	cancel()
	_, err = inst1.Allow(canceledCtx, outbound.PolicyAuthLoginFail, realmID,
		outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "failclosed@rl.test"},
	)
	if !errors.Is(err, outbound.ErrRateLimitUnavailable) {
		t.Fatalf("expected ErrRateLimitUnavailable on DB failure, got %v", err)
	}
}

func BenchmarkPostgreSQL19RateLimit(b *testing.B) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		b.Skip("IDENTRA_TEST_DATABASE_URL and IDENTRA_TEST_MIGRATOR_DATABASE_URL required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		b.Fatalf("migrate: %v", err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		b.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	cat := ratelimit.DefaultCatalog()
	cat.Policies[outbound.PolicyAuthLoginFail] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeGlobal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPID: {Rate: rate.Limit(100000), Burst: 1000000},
			outbound.DimID:   {Rate: rate.Limit(100000), Burst: 1000000},
		},
	}
	lim, err := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{
		Pool:    pool,
		Catalog: cat,
		Hasher:  ratelimit.NewKeyHasher([]byte("BENCH-MASTER-KEY-0123456789ABCDEF")),
		Timeout: 5 * time.Second,
	})
	if err != nil {
		b.Fatal(err)
	}
	realmID := uuid.NewV7()

	b.Run("Sequential_2Dim", func(b *testing.B) {
		latencies := make([]time.Duration, 0, b.N)
		b.ResetTimer()
		for i := range b.N {
			key := fmt.Sprintf("u-%d@bench.test", i%256)
			start := time.Now()
			_, err := lim.Allow(ctx, outbound.PolicyAuthLoginFail, realmID,
				outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: "198.51.100.1|" + key},
				outbound.RateLimitSubject{Dimension: outbound.DimID, Key: key},
			)
			latencies = append(latencies, time.Since(start))
			if err != nil {
				b.Fatalf("Allow: %v", err)
			}
		}
		b.StopTimer()
		reportPGPercentiles(b, latencies)
	})

	b.Run("Parallel16_2Dim", func(b *testing.B) {
		var counter atomic.Uint64
		var mu sync.Mutex
		var allLatencies []time.Duration
		b.SetParallelism(2)
		b.ResetTimer()
		wallStart := time.Now()
		b.RunParallel(func(pb *testing.PB) {
			local := make([]time.Duration, 0, 256)
			for pb.Next() {
				n := counter.Add(1) % 256
				key := fmt.Sprintf("pu-%d@bench.test", n)
				start := time.Now()
				_, err := lim.Allow(ctx, outbound.PolicyAuthLoginFail, realmID,
					outbound.RateLimitSubject{Dimension: outbound.DimIPID, Key: "198.51.100.2|" + key},
					outbound.RateLimitSubject{Dimension: outbound.DimID, Key: key},
				)
				local = append(local, time.Since(start))
				if err != nil {
					b.Errorf("Allow: %v", err)
					return
				}
			}
			mu.Lock()
			allLatencies = append(allLatencies, local...)
			mu.Unlock()
		})
		wallElapsed := time.Since(wallStart)
		b.StopTimer()
		if wallElapsed > 0 {
			b.ReportMetric(float64(b.N)/wallElapsed.Seconds(), "ops/s")
		}
		reportPGPercentiles(b, allLatencies)
	})
}

func reportPGPercentiles(b *testing.B, latencies []time.Duration) {
	b.Helper()
	if len(latencies) == 0 {
		return
	}
	slices.Sort(latencies)
	pct := func(p int) float64 {
		idx := max((len(latencies)*p+99)/100-1, 0)
		return float64(latencies[idx].Microseconds()) / 1000.0
	}
	b.ReportMetric(pct(50), "p50_ms")
	b.ReportMetric(pct(95), "p95_ms")
	b.ReportMetric(pct(99), "p99_ms")
}
