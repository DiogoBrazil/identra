package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

func TestPostgreSQL19RuntimeOperationalGrants(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		if os.Getenv("IDENTRA_TEST_REQUIRE_POSTGRES") == "1" {
			t.Fatal("both PostgreSQL integration DSNs are required")
		}
		t.Skip("both PostgreSQL integration DSNs are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatalf("open runtime pool: %v", err)
	}
	defer pool.Close()

	var role string
	var major int
	var privileged, migratorMembership, migrationWrite, auditReadInsert, auditMutation bool
	err = pool.QueryRow(ctx, `
		SELECT current_user, current_setting('server_version_num')::int / 10000,
		       rolsuper OR rolbypassrls OR rolcreaterole OR rolinherit,
		       pg_has_role(current_user, 'identra_migrator', 'MEMBER'),
		       has_table_privilege('public.goose_db_version', 'INSERT,UPDATE,DELETE'),
		       has_table_privilege('public.audit_events', 'SELECT') AND has_table_privilege('public.audit_events', 'INSERT'),
		       has_table_privilege('public.audit_events', 'UPDATE,DELETE,TRUNCATE')
		FROM pg_roles WHERE rolname = current_user`).Scan(
		&role, &major, &privileged, &migratorMembership, &migrationWrite, &auditReadInsert, &auditMutation)
	if err != nil {
		t.Fatalf("read runtime privileges: %v", err)
	}
	if role != "identra_app" || major != 19 || privileged || migratorMembership {
		t.Fatalf("unexpected connection identity: role=%s postgres=%d privileged=%t migratorMembership=%t", role, major, privileged, migratorMembership)
	}
	if migrationWrite || !auditReadInsert || auditMutation {
		t.Fatalf("unexpected grants: migrationWrite=%t auditReadInsert=%t auditMutation=%t", migrationWrite, auditReadInsert, auditMutation)
	}
}
