package integration

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	adminusecase "github.com/DiogoBrazil/identra/internal/application/usecase/admin"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

func TestPostgreSQL19SingleAdministratorBootstrap(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var existing int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM administrators`).Scan(&existing); err != nil || existing != 0 {
		t.Fatalf("bootstrap regression requires a disposable database with no administrators: count=%d err=%v", existing, err)
	}

	name := "bootstrap-" + uuid.NewString()
	workerDSN, err := url.Parse(appDSN)
	if err != nil {
		t.Fatal(err)
	}
	params := workerDSN.Query()
	params.Set("application_name", name)
	workerDSN.RawQuery = params.Encode()
	workers, err := database.NewPool(ctx, workerDSN.String())
	if err != nil {
		t.Fatal(err)
	}
	defer workers.Close()
	// SHARE lets both callers read the initial state but holds their INSERTs.
	barrier, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = barrier.Rollback(context.Background()) }()
	if _, err := barrier.Exec(ctx, `LOCK TABLE administrators IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}

	emails := []string{name + "-one@example.test", name + "-two@example.test"}
	defer func() {
		cancel()
		_ = barrier.Rollback(context.Background())
		cleanupCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := pool.Exec(cleanupCtx, `DELETE FROM administrators WHERE email = ANY($1)`, emails); err != nil {
			t.Errorf("clean synthetic administrators: %v", err)
		}
	}()
	txManager := postgres.NewTxManager(workers)
	events := auditusecase.NewService(postgres.NewAuditRepository(workers))
	service := adminusecase.NewService(postgres.NewAdminRepository(workers), cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{}, 2), nil, nil, txManager, events, nil)
	type result struct {
		admin adminentity.Administrator
		err   error
	}
	results := make(chan result, len(emails))
	for _, email := range emails {
		go func() {
			created, err := service.BootstrapGlobalAdmin(ctx, email, "synthetic-strong-bootstrap-credential")
			results <- result{admin: created, err: err}
		}()
	}
	// Wait for PostgreSQL to report both callers blocked. With the fix, one waits
	// on the INSERT and the other on the advisory lock held by the first caller.
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		var waiting int
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM pg_stat_activity
			WHERE application_name = $1 AND wait_event_type = 'Lock'`, name).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == len(emails) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("both bootstrap transactions did not reach the lock barrier")
		case <-poll.C:
		}
	}
	if err := barrier.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var succeeded, rejected int
	var winner uuid.UUID
	for range emails {
		select {
		case got := <-results:
			switch {
			case got.err == nil:
				succeeded++
				winner = got.admin.ID
			case errors.Is(got.err, adminentity.ErrBootstrapAlreadyDone):
				rejected++
			default:
				t.Fatal(got.err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("expected one bootstrap success and one refusal, got %d and %d", succeeded, rejected)
	}
	var persisted, recorded int
	err = database.WithinGlobalAuditTx(ctx, pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT (SELECT count(*) FROM administrators WHERE is_global_admin AND enabled),
			       (SELECT count(*) FROM audit_events WHERE event_type = 'admin.bootstrapped' AND actor_id = $1)`, winner).Scan(&persisted, &recorded)
	})
	if err != nil || persisted != 1 || recorded != 1 {
		t.Fatalf("expected one persisted global admin and bootstrap event: admins=%d events=%d err=%v", persisted, recorded, err)
	}
}
