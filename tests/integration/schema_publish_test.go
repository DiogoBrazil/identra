package integration

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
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
	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(key)
	auditor := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, auditor, nil)
	r, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "schema-tx-" + uuid.NewV4().String()[:8], DisplayName: "Schema Transaction"})
	if err != nil {
		t.Fatal(err)
	}
	ids := identityusecase.NewService(postgres.NewIdentityRepository(pool), nil, indexHasher, txManager, auditor, nil, nil)
	draft, err := ids.CreateSchemaDraft(ctx, r.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "nickname", Label: "Nickname", Type: identityentity.TypeString, Unique: true, EditableByUser: true},
		{Name: "extra", Label: "Extra", Type: identityentity.TypeBoolean, EditableByUser: true},
		{Name: "username", Label: "Username", Type: identityentity.TypeString, Required: true, Unique: true, LoginIdentifier: true},
		{Name: "registration", Label: "Registration", Type: identityentity.TypeString, Required: true, Unique: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ids.PublishSchema(ctx, r.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}
	u, err := ids.CreateUser(ctx, r.ID, "test", nil, map[string]any{"nickname": "ali", "extra": false, "username": "alice", "registration": "reg-1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateUser(ctx, r.ID, "test", nil, map[string]any{"username": "bob", "registration": "alice"}, ""); err != nil {
		t.Fatal(err)
	}
	// Schemas published before ADR-0016 may have several login identifiers, and keep signing users in.
	if err := database.WithinRealmTx(ctx, pool, r.ID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE user_unique_attributes SET is_login_identifier = true WHERE attribute_id = $1`, draft.Definition.Attributes[3].ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE user_schema_versions SET definition = jsonb_set(definition, '{attributes,3,login_identifier}', 'true') WHERE id = $1`, draft.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ids = identityusecase.NewService(postgres.NewIdentityRepository(pool), nil, indexHasher, txManager, auditor, nil, nil)
	if _, err := ids.LookupByLoginIdentifier(ctx, r.ID, "alice"); !errors.Is(err, identityentity.ErrUserNotFound) {
		t.Errorf("expected ambiguous identifier to be rejected, got %v", err)
	}
	def := draft.Definition
	def.Attributes = append(def.Attributes, identityentity.AttributeDefinition{Name: "department", Label: "Department", Type: identityentity.TypeString, Required: true})
	badDraft, err := ids.CreateSchemaDraft(ctx, r.ID, nil, def)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ids.PublishSchema(ctx, r.ID, nil, badDraft.VersionNumber); !errors.Is(err, identityentity.ErrIncompatibleSchemaChange) {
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

	trimmed := draft.Definition
	trimmed.Attributes = trimmed.Attributes[2:]
	removal, err := ids.CreateSchemaDraft(ctx, r.ID, nil, trimmed)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = ids.PublishSchema(ctx, r.ID, nil, removal.VersionNumber)
	var blocked *identityentity.BlockingAttributesError
	if !errors.As(err, &blocked) || !slices.Equal(blocked.Names, []string{"nickname", "extra"}) {
		t.Fatalf("missing removal details: %v", err)
	}
	_, err = ids.UpdateUser(ctx, r, "user", &u.ID, u.ID, u.Version, inbound.UserUpdate{SelfEdit: true, Attributes: map[string]any{"nickname": nil, "extra": nil}})
	if err != nil {
		t.Fatal(err)
	}
	_, impact, err := ids.PublishSchema(ctx, r.ID, nil, removal.VersionNumber)
	if err != nil || len(impact.RemovedAttributeIDs) != 2 {
		t.Fatalf("unused removal: %+v %v", impact, err)
	}
}
