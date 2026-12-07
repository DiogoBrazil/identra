package integration

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

func TestPostgreSQL19SchemaPublicationPreservesIdentityAndRejectsAmbiguity(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	key := []byte("0123456789abcdef0123456789abcdef")
	cipher, err := crypto.NewEnvelopeCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	auditor := audit.NewService(audit.NewPostgresRepository(pool))
	realms := realm.NewService(realm.NewPostgresRepository(pool, auditor), cipher)
	r, err := realms.Create(ctx, nil, realm.CreateParams{Slug: "schema-tx-" + uuid.NewString()[:8], DisplayName: "Schema Transaction"})
	if err != nil {
		t.Fatal(err)
	}
	ids := identity.NewService(identity.NewPostgresRepository(pool, auditor), nil, key)
	draft, err := ids.CreateSchemaDraft(ctx, r.ID, nil, identity.SchemaDefinition{Attributes: []identity.AttributeDefinition{
		{Name: "username", Label: "Username", Type: identity.TypeString, Required: true, Unique: true, LoginIdentifier: true},
		{Name: "registration", Label: "Registration", Type: identity.TypeString, Required: true, Unique: true, LoginIdentifier: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ids.PublishSchema(ctx, r.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}
	u, err := ids.CreateUser(ctx, r.ID, "test", nil, map[string]any{"username": "alice", "registration": "reg-1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateUser(ctx, r.ID, "test", nil, map[string]any{"username": "bob", "registration": "alice"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := ids.LookupByLoginIdentifier(ctx, r.ID, "alice"); !errors.Is(err, identity.ErrUserNotFound) {
		t.Errorf("expected ambiguous identifier to be rejected, got %v", err)
	}
	def := draft.Definition
	def.Attributes = append(def.Attributes, identity.AttributeDefinition{Name: "department", Label: "Department", Type: identity.TypeString, Required: true})
	badDraft, err := ids.CreateSchemaDraft(ctx, r.ID, nil, def)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ids.PublishSchema(ctx, r.ID, nil, badDraft.VersionNumber); !errors.Is(err, identity.ErrIncompatibleSchemaChange) {
		t.Errorf("expected incompatible schema publication to be rejected, got %v", err)
	}
	current, err := ids.GetPublishedSchema(ctx, r.ID)
	if err != nil || current.ID != draft.ID {
		t.Fatalf("incompatible publication changed the published schema: %v", err)
	}
	resolved, err := ids.LookupByLoginIdentifier(ctx, r.ID, "reg-1")
	if err != nil || resolved.ID != u.ID || resolved.SchemaVersion != draft.VersionNumber {
		t.Fatalf("incompatible publication changed the existing user or identifier: %v", err)
	}
}
