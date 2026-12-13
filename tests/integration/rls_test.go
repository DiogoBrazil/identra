package integration

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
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

	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	auditSvc := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realmSvc := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, auditSvc, nil)

	slugA := "rls-a-" + uuid.NewV4().String()[:8]
	slugB := "rls-b-" + uuid.NewV4().String()[:8]
	realmA, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{Slug: slugA, DisplayName: "RLS A"})
	if err != nil {
		t.Fatalf("create realmA: %v", err)
	}
	realmB, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{Slug: slugB, DisplayName: "RLS B"})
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

// TestPostgreSQL19IdentitySchemaUniquenessAndRLS validates dynamic user schemas,
// atomic unique attributes under concurrency, and RLS isolation on users/user_unique_attributes.
func TestPostgreSQL19IdentitySchemaUniquenessAndRLS(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	if appDSN == "" {
		t.Skip("IDENTRA_TEST_DATABASE_URL not set; skipping PostgreSQL 19 identity RLS integration test")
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

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	txManager := postgres.NewTxManager(pool)
	cipher, _ := cryptoadapter.NewEnvelopeCipher(masterKey)
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 4)
	auditSvc := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realmSvc := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, auditSvc, nil)
	idSvc := identityusecase.NewService(postgres.NewIdentityRepository(pool), hasher, indexHasher, txManager, auditSvc, nil, nil)

	realmA, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{Slug: "id-a-" + uuid.NewV4().String()[:8], DisplayName: "ID A"})
	if err != nil {
		t.Fatalf("create realmA: %v", err)
	}
	realmB, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{Slug: "id-b-" + uuid.NewV4().String()[:8], DisplayName: "ID B"})
	if err != nil {
		t.Fatalf("create realmB: %v", err)
	}

	for _, rID := range []uuid.UUID{realmA.ID, realmB.ID} {
		draft, err := idSvc.CreateSchemaDraft(ctx, rID, nil, identityentity.SchemaDefinition{
			Attributes: []identityentity.AttributeDefinition{
				{Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true},
				{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
			},
		})
		if err != nil {
			t.Fatalf("CreateSchemaDraft: %v", err)
		}
		if _, _, err := idSvc.PublishSchema(ctx, rID, nil, draft.VersionNumber); err != nil {
			t.Fatalf("PublishSchema: %v", err)
		}
	}

	var wins, dupes atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := idSvc.CreateUser(ctx, realmA.ID, "administrator", nil, map[string]any{
				"name":  "Concurrent",
				"email": "concurrent@example.com",
			}, "")
			if err == nil {
				wins.Add(1)
			} else if errors.Is(err, identityentity.ErrDuplicateAttribute) {
				dupes.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || dupes.Load() != 9 {
		t.Fatalf("expected 1 win / 9 dupes, got %d / %d", wins.Load(), dupes.Load())
	}

	if _, err := idSvc.CreateUser(ctx, realmB.ID, "administrator", nil, map[string]any{
		"name":  "Realm B User",
		"email": "concurrent@example.com",
	}, ""); err != nil {
		t.Fatalf("expected same email allowed in separate realmB, got %v", err)
	}

	var userCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		t.Fatalf("query users without context: %v", err)
	}
	if userCount != 0 {
		t.Fatalf("RLS fail-closed violated on users: got %d rows", userCount)
	}
}
