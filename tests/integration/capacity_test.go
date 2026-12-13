package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	router "github.com/DiogoBrazil/identra/internal/adapters/inbound/http"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// TestPostgreSQL19Capacity measures the security-critical request paths (client_credentials with
// private_key_jwt and DPoP, introspection with client authentication, signed management reads)
// on a real PostgreSQL 19 under sustained closed-loop load, for several pool sizes and worker
// counts. It is opt-in (IDENTRA_CAPACITY=1) and reports, per point, throughput, latency
// percentiles, failures, pool acquire waits and process CPU time.
//
// The handlers run in-process without the rate limiter, and the load generator shares the CPU
// with the server, so the numbers are a lower bound of one instance's core capacity, not of a
// deployment. Acceptance: no failures below saturation, no request outliving its deadline, and
// graceful degradation (latency grows, requests still complete) above it.
//
// Knobs: IDENTRA_CAPACITY_POOLS (default 4,12,24), IDENTRA_CAPACITY_WORKERS (default 8,64,256),
// IDENTRA_CAPACITY_DURATION per point (default 60s), IDENTRA_CAPACITY_SCENARIOS (default
// client_credentials,introspection,management_read).
func TestPostgreSQL19Capacity(t *testing.T) {
	if os.Getenv("IDENTRA_CAPACITY") != "1" {
		t.Skip("set IDENTRA_CAPACITY=1 to measure capacity")
	}
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Fatal("both PostgreSQL integration DSNs are required")
	}
	ints := func(name, def string) []int {
		raw := os.Getenv(name)
		if raw == "" {
			raw = def
		}
		var out []int
		for _, part := range strings.Split(raw, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || n < 1 {
				t.Fatalf("%s: invalid value %q", name, part)
			}
			out = append(out, n)
		}
		return out
	}
	pools := ints("IDENTRA_CAPACITY_POOLS", "4,12,24")
	workerCounts := ints("IDENTRA_CAPACITY_WORKERS", "8,64,256")
	duration := 60 * time.Second
	if raw := os.Getenv("IDENTRA_CAPACITY_DURATION"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second {
			t.Fatalf("IDENTRA_CAPACITY_DURATION: invalid %q", raw)
		}
		duration = d
	}
	scenarios := strings.Split(os.Getenv("IDENTRA_CAPACITY_SCENARIOS"), ",")
	if os.Getenv("IDENTRA_CAPACITY_SCENARIOS") == "" {
		scenarios = []string{"client_credentials", "introspection", "management_read"}
	}

	ctx := context.Background()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	sep := "?"
	if strings.Contains(appDSN, "?") {
		sep = "&"
	}
	t.Logf("GOMAXPROCS-visible CPUs=%d, request deadline=%s, %s per point", runtime.NumCPU(), router.RequestDeadline, duration)
	t.Logf("%-18s %4s %7s %9s %8s %9s %9s %9s %9s %9s %12s %8s",
		"scenario", "pool", "workers", "requests", "failures", "req/s", "p50", "p95", "p99", "max", "avg_acq_wait", "cpu_s")
	for _, poolSize := range pools {
		pool, err := database.NewPool(ctx, appDSN+sep+"pool_max_conns="+strconv.Itoa(poolSize))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close) // after the fixture's own cleanups, which still use the pool
		f := newSecurityFixture(t, ctx, pool, router.RequestDeadline)
		calls := map[string]func() *httptest.ResponseRecorder{
			"client_credentials": f.token,
			"introspection":      f.backchannel("/introspect"),
			"management_read":    f.managementRead,
		}
		for _, scenario := range scenarios {
			call, ok := calls[strings.TrimSpace(scenario)]
			if !ok {
				t.Fatalf("unknown scenario %q", scenario)
			}
			for _, workers := range workerCounts {
				f.renewAccessToken() // every point starts with a token valid for longer than it runs
				r := runClosedLoop(call, workers, duration, pool.Stat)
				t.Logf("%-18s %4d %7d %9d %8d %9.1f %9s %9s %9s %9s %12s %8.1f",
					scenario, poolSize, workers, r.requests, r.failures, r.throughput, ms(r.p50), ms(r.p95), ms(r.p99), ms(r.max), ms(r.avgAcquireWait), r.cpu.Seconds())
				if r.failures > 0 {
					t.Errorf("%s pool=%d workers=%d: %d failures; first: %s", scenario, poolSize, workers, r.failures, r.firstFailure)
				}
				if r.max > router.RequestDeadline+time.Second {
					t.Errorf("%s pool=%d workers=%d: a request took %s, beyond the request deadline", scenario, poolSize, workers, r.max)
				}
				time.Sleep(2 * time.Second) // let the pool settle between points
			}
		}
	}
}

type capacityResult struct {
	requests, failures int64
	firstFailure       string
	throughput         float64
	p50, p95, p99, max time.Duration
	avgAcquireWait     time.Duration // mean wait for a pooled connection
	cpu                time.Duration // process CPU time (server and load generator)
}

type poolStat interface {
	AcquireDuration() time.Duration
	AcquireCount() int64
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond)) }

func runClosedLoop[S poolStat](call func() *httptest.ResponseRecorder, workers int, duration time.Duration, stat func() S) capacityResult {
	before := stat()
	cpuBefore := processCPU()
	stop := time.Now().Add(duration)
	latencies := make([][]time.Duration, workers)
	var requests, failures atomic.Int64
	var firstFailure atomic.Value
	var wg sync.WaitGroup
	began := time.Now()
	for w := range workers {
		wg.Go(func() {
			for time.Now().Before(stop) {
				start := time.Now()
				rec := call()
				latencies[w] = append(latencies[w], time.Since(start))
				requests.Add(1)
				if rec.Code != http.StatusOK {
					failures.Add(1)
					firstFailure.CompareAndSwap(nil, fmt.Sprintf("%d %.200s", rec.Code, rec.Body.String()))
				}
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(began)
	after := stat()
	all := slices.Concat(latencies...)
	slices.Sort(all)
	pct := func(p int) time.Duration {
		if len(all) == 0 {
			return 0
		}
		return all[(len(all)*p+99)/100-1]
	}
	r := capacityResult{
		requests: requests.Load(), failures: failures.Load(),
		throughput: float64(requests.Load()) / elapsed.Seconds(),
		p50:        pct(50), p95: pct(95), p99: pct(99),
		cpu: processCPU() - cpuBefore,
	}
	if acquires := after.AcquireCount() - before.AcquireCount(); acquires > 0 {
		r.avgAcquireWait = (after.AcquireDuration() - before.AcquireDuration()) / time.Duration(acquires)
	}
	if len(all) > 0 {
		r.max = all[len(all)-1]
	}
	if v, ok := firstFailure.Load().(string); ok {
		r.firstFailure = v
	}
	return r
}

func processCPU() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
