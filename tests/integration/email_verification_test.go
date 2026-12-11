package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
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
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/migrations"
)

func TestPostgreSQL19EmailVerificationLinks(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, nil)
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	identities := identityusecase.NewService(postgres.NewIdentityRepository(pool), hasher, indexHasher, txManager, events, nil, nil)
	tokens := postgres.NewVerificationTokenRepository(pool)

	rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "verify-" + uuid.NewV4().String()[:8], DisplayName: "Verify"})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
		t.Fatal(err)
	}

	user, err := identities.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"email": "nova@example.test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if user.EmailVerified() {
		t.Fatal("new user must start unverified")
	}
	verifiedUser, err := identities.CreateUserWithOptions(ctx, rl.ID, "administrator", nil, map[string]any{"email": "ok@example.test"}, "", inbound.CreateUserOptions{EmailVerified: true})
	if err != nil || !verifiedUser.EmailVerified() {
		t.Fatalf("administrator-verified user must be stored verified: %v", err)
	}

	// token_hash is unique across the database, so salt with the realm to keep reruns independent.
	hashOf := func(raw string) []byte { h := sha256.Sum256([]byte(rl.ID.String() + raw)); return h[:] }
	expires := time.Now().Add(time.Hour)
	if err := tokens.IssueVerificationToken(ctx, rl.ID, user.ID, "nova@example.test", hashOf("first"), expires); err != nil {
		t.Fatal(err)
	}
	if err := tokens.IssueVerificationToken(ctx, rl.ID, user.ID, "nova@example.test", hashOf("second"), expires); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.PeekVerificationToken(ctx, rl.ID, hashOf("first")); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("issuing a link must retire the previous one, got %v", err)
	}
	tok, err := tokens.PeekVerificationToken(ctx, rl.ID, hashOf("second"))
	if err != nil || tok.UserID != user.ID || tok.HasPassword {
		t.Fatalf("unexpected pending token %+v: %v", tok, err)
	}

	// Without a password the link cannot complete confirm-only, and the failed attempt rolls back.
	if _, err := tokens.CompleteVerification(ctx, rl.ID, hashOf("second"), "email", ""); !errors.Is(err, authentity.ErrPasswordRequired) {
		t.Fatalf("expected ErrPasswordRequired, got %v", err)
	}
	newHash, err := hasher.Hash(ctx, "nova-strong-password-15")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.CompleteVerification(ctx, rl.ID, hashOf("second"), "email", newHash); err != nil {
		t.Fatalf("CompleteVerification: %v", err)
	}
	got, err := identities.GetUser(ctx, rl.ID, user.ID)
	if err != nil || !got.EmailVerified() {
		t.Fatalf("expected verified user after completing the link: %v", err)
	}
	if has, err := tokens.HasPasswordCredential(ctx, rl.ID, user.ID); err != nil || !has {
		t.Fatalf("expected password stored by the link: %v", err)
	}
	if _, err := tokens.CompleteVerification(ctx, rl.ID, hashOf("second"), "email", newHash); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("a link works once, got %v", err)
	}

	// A link issued for an address the user no longer has must not verify the new one.
	if _, err := identities.SetEmailVerified(ctx, rl.ID, "administrator", nil, user.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := tokens.IssueVerificationToken(ctx, rl.ID, user.ID, "nova@example.test", hashOf("third"), expires); err != nil {
		t.Fatal(err)
	}
	if _, err := identities.UpdateUserProfile(ctx, rl.ID, "administrator", nil, user.ID, got.Version, map[string]any{"email": "changed@example.test"}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.CompleteVerification(ctx, rl.ID, hashOf("third"), "email", ""); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("expected stale address to be rejected, got %v", err)
	}
	got, _ = identities.GetUser(ctx, rl.ID, user.ID)
	if got.EmailVerified() {
		t.Fatal("a rejected link must not verify the user")
	}

	// RLS: another realm cannot see or use the token.
	other, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "verify-other-" + uuid.NewV4().String()[:8], DisplayName: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.IssueVerificationToken(ctx, rl.ID, user.ID, "changed@example.test", hashOf("fourth"), expires); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.PeekVerificationToken(ctx, other.ID, hashOf("fourth")); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("token leaked across realms: %v", err)
	}
	var count int
	if err := database.WithinRealmTx(ctx, pool, other.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE email_verified_at IS NOT NULL AND id = $1`, user.ID).Scan(&count)
	}); err != nil || count != 0 {
		t.Fatalf("users leaked across realms: count=%d err=%v", count, err)
	}
}

// TestPostgreSQL19EmailVerificationBackfillUnderForcedRLS runs the backfill block of migration
// 00009 as the table owner, which FORCE ROW LEVEL SECURITY still restricts, against users that
// exist without a verification date.
func TestPostgreSQL19EmailVerificationBackfillUnderForcedRLS(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	migratorDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	if appDSN == "" || migratorDSN == "" {
		t.Skip("both PostgreSQL integration DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := database.Migrate(ctx, migratorDSN); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	migrator, err := database.NewPool(ctx, migratorDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer migrator.Close()

	raw, err := migrations.FS.ReadFile("00009_email_verification.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	start := strings.Index(sql, "-- +goose StatementBegin")
	end := strings.Index(sql, "-- +goose StatementEnd")
	if start < 0 || end < start {
		t.Fatal("backfill block not found in migration 00009")
	}
	backfill := sql[start+len("-- +goose StatementBegin") : end]

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, nil)
	identities := identityusecase.NewService(postgres.NewIdentityRepository(pool), nil, indexHasher, txManager, events, nil, nil)

	// Users as they existed before the migration: no verification date, in two realms.
	legacy := map[uuid.UUID]uuid.UUID{} // user -> realm
	for _, prefix := range []string{"backfill-a-", "backfill-b-"} {
		rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: prefix + uuid.NewV4().String()[:8], DisplayName: "Backfill"})
		if err != nil {
			t.Fatal(err)
		}
		draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
			t.Fatal(err)
		}
		u, err := identities.CreateUser(ctx, rl.ID, "administrator", nil, map[string]any{"email": "legacy@" + rl.Slug + ".test"}, "")
		if err != nil {
			t.Fatal(err)
		}
		if u.EmailVerified() {
			t.Fatal("fixture user must start unverified, as before the migration")
		}
		legacy[u.ID] = rl.ID
	}

	if _, err := migrator.Exec(ctx, backfill); err != nil {
		t.Fatalf("backfill failed as table owner: %v", err)
	}

	var visible int
	if err := migrator.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if visible != 0 {
		t.Fatalf("RLS must still hide users from the owner outside a realm scope, saw %d", visible)
	}
	for userID, realmID := range legacy {
		u, err := identities.GetUser(ctx, realmID, userID)
		if err != nil {
			t.Fatal(err)
		}
		if !u.EmailVerified() {
			t.Fatalf("backfill left user %s unverified", userID)
		}
	}
}
