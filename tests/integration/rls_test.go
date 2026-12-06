package integration

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

// TestPostgreSQL19RLSAndRealmIsolation runs against a real PostgreSQL 19 instance when
// IDENTRA_TEST_DATABASE_URL is configured (using the runtime role identra_app without BYPASSRLS).
func TestPostgreSQL19RLSAndRealmIsolation(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	if appDSN == "" {
		t.Skip("IDENTRA_TEST_DATABASE_URL not set; skipping PostgreSQL 19 RLS integration test")
	}

	ctx := context.Background()
	if migDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL"); migDSN != "" {
		if err := database.Migrate(ctx, migDSN); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
	}

	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()

	cipher, err := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	auditSvc := audit.NewService(audit.NewPostgresRepository(pool))
	realmSvc := realm.NewService(realm.NewPostgresRepository(pool, auditSvc), cipher)

	slugA := "rls-a-" + uuid.NewString()[:8]
	slugB := "rls-b-" + uuid.NewString()[:8]
	realmA, err := realmSvc.Create(ctx, nil, realm.CreateParams{Slug: slugA, DisplayName: "RLS A"})
	if err != nil {
		t.Fatalf("create realmA: %v", err)
	}
	realmB, err := realmSvc.Create(ctx, nil, realm.CreateParams{Slug: slugB, DisplayName: "RLS B"})
	if err != nil {
		t.Fatalf("create realmB: %v", err)
	}

	// 1. Querying signing_keys WITHOUT WithinRealmTx must fail closed (0 rows)
	var countNoCtx int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM signing_keys`).Scan(&countNoCtx); err != nil {
		t.Fatalf("query without realm context: %v", err)
	}
	if countNoCtx != 0 {
		t.Fatalf("RLS fail-closed violated: expected 0 signing_keys without context, got %d", countNoCtx)
	}

	// 2. Concurrent WithinRealmTx must never leak context between pooled connections
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			target := realmA.ID
			other := realmB.ID
			if idx%2 == 1 {
				target = realmB.ID
				other = realmA.ID
			}
			err := database.WithinRealmTx(ctx, pool, target, func(tx pgx.Tx) error {
				var ownCount, crossCount int
				if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM signing_keys WHERE realm_id = $1`, target).Scan(&ownCount); err != nil {
					return err
				}
				if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM signing_keys WHERE realm_id = $1`, other).Scan(&crossCount); err != nil {
					return err
				}
				if ownCount != 1 || crossCount != 0 {
					t.Errorf("RLS isolation mismatch: own=%d cross=%d", ownCount, crossCount)
				}
				return nil
			})
			if err != nil {
				t.Errorf("WithinRealmTx: %v", err)
			}
		}(i)
	}
	wg.Wait()
}
