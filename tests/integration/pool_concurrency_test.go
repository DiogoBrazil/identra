package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// TestPostgreSQL19ConcurrencyAbovePoolCapacity is the regression test for the pool deadlock in
// which a request held one pooled connection (key lookup under FOR SHARE) while waiting for a
// second one (replay consumption). With a pool of two connections and eight times as many
// concurrent requests on every path that verifies a client assertion, an HTTP message signature,
// or a DPoP proof, every request must complete successfully within its own deadline.
func TestPostgreSQL19ConcurrencyAbovePoolCapacity(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	const poolSize, concurrency = 2, 16
	ctx, stop := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(stop)
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	sep := "?"
	if strings.Contains(appDSN, "?") {
		sep = "&"
	}
	pool, err := database.NewPool(ctx, appDSN+sep+"pool_max_conns=2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if got := pool.Config().MaxConns; got != poolSize {
		t.Fatalf("pool MaxConns = %d, want %d", got, poolSize)
	}
	f := newSecurityFixture(t, ctx, pool, 5*time.Second)

	for _, tc := range []struct {
		name string
		call func() *httptest.ResponseRecorder
	}{
		{"client_credentials", f.token},
		{"introspection", f.backchannel("/introspect")},
		{"revocation", f.backchannel("/revoke")},
		{"signed_management_read", f.managementRead},
		{"idempotent_management_create", f.managementCreate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codes := make([]int, concurrency)
			bodies := make([]string, concurrency)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range concurrency {
				wg.Go(func() {
					<-start
					rec := tc.call()
					codes[i], bodies[i] = rec.Code, rec.Body.String()
				})
			}
			began := time.Now()
			close(start)
			wg.Wait()
			elapsed := time.Since(began)
			for i, code := range codes {
				if code != http.StatusOK {
					t.Errorf("request %d: %d %s", i, code, bodies[i])
				}
			}
			if elapsed > 10*time.Second {
				t.Errorf("%d concurrent requests on a %d-connection pool took %v", concurrency, poolSize, elapsed)
			}
			t.Logf("%d concurrent requests on a %d-connection pool completed in %v", concurrency, poolSize, elapsed)
		})
	}
}
