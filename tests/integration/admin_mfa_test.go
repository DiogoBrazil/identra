package integration

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// TestPostgreSQL19AdminTOTPLifecycle covers the administrator TOTP columns: a pending secret leaves
// the active one in place, activation only promotes the secret that was confirmed, and a time step
// is accepted once.
func TestPostgreSQL19AdminTOTPLifecycle(t *testing.T) {
	appDSN, migratorDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL"), os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close) // registered first so it runs after the row cleanup below
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO administrators (id, email, password_hash) VALUES ($1, $2, 'x')`, id, "mfa-"+id.String()+"@example.test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The bootstrap regression test needs a database without administrators.
		if _, err := pool.Exec(context.Background(), `DELETE FROM administrators WHERE id = $1`, id); err != nil {
			t.Errorf("clean synthetic administrator: %v", err)
		}
	})
	repo := postgres.NewAdminRepository(pool)

	if err := repo.SavePendingTOTP(ctx, id, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := repo.ActivateTOTP(ctx, id, []byte("stale"), 100); !errors.Is(err, adminentity.ErrMFANotPending) {
		t.Fatalf("only the pending secret may be activated, got %v", err)
	}
	if err := repo.ActivateTOTP(ctx, id, []byte("first"), 100); err != nil {
		t.Fatal(err)
	}
	if err := repo.SavePendingTOTP(ctx, id, []byte("second")); err != nil {
		t.Fatal(err)
	}
	adm, err := repo.GetByID(ctx, id)
	if err != nil || !adm.MFAEnabled || string(adm.TOTPSecretEnc) != "first" || string(adm.TOTPPendingEnc) != "second" || adm.TOTPLastTimestep != 100 {
		t.Fatalf("a new enrollment must keep the active secret: %+v err=%v", adm, err)
	}
	if err := repo.ConsumeTOTPStep(ctx, id, 100); !errors.Is(err, adminentity.ErrMFACodeReused) {
		t.Fatalf("the step used at activation must not be accepted again, got %v", err)
	}
	if err := repo.ConsumeTOTPStep(ctx, id, 101); err != nil {
		t.Fatal(err)
	}
	if err := repo.DisableTOTP(ctx, id); err != nil {
		t.Fatal(err)
	}
	adm, _ = repo.GetByID(ctx, id)
	if adm.MFAEnabled || adm.TOTPSecretEnc != nil || adm.TOTPPendingEnc != nil || adm.TOTPLastTimestep != 0 {
		t.Fatalf("disable must clear every TOTP field: %+v", adm)
	}
}
