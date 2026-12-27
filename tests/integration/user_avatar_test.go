package integration

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/imaging"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

func avatarPNG(t *testing.T, w, h int, shade uint8) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: shade, G: uint8(x % 256), B: uint8(y % 256), A: 0xFF})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestPostgreSQL19UserAvatarPersistenceRLSAndCascade verifies user avatar persistence,
// atomic creation with avatar, replacement without orphans, fail-closed RLS on user_avatars,
// ON DELETE CASCADE when a user is deleted, and non-blocking schema removal of the avatar attribute.
func TestPostgreSQL19UserAvatarPersistenceRLSAndCascade(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	if appDSN == "" {
		t.Skip("IDENTRA_TEST_DATABASE_URL not set; skipping PostgreSQL 19 user avatar integration test")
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
	cipher, err := cryptoadapter.NewEnvelopeCipher(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	txManager := postgres.NewTxManager(pool)
	auditSvc := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realmRepo := postgres.NewRealmRepository(pool)
	realmSvc := realmusecase.NewService(realmRepo, cryptoadapter.NewES256KeyGenerator(cipher), txManager, auditSvc, nil)

	idRepo := postgres.NewIdentityRepository(pool)
	idSvc := identityusecase.NewService(
		idRepo,
		cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{}, 0),
		cryptoadapter.NewHKDFIndexHasher(masterKey),
		txManager,
		auditSvc,
		nil,
		realmRepo,
		identityusecase.WithAvatarSanitizer(imaging.NewAvatarSanitizer()),
		identityusecase.WithAvatarRepository(idRepo),
	)

	realmA, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{Slug: "av-a-" + uuid.NewV4().String()[:8], DisplayName: "Avatar A"})
	if err != nil {
		t.Fatal(err)
	}
	realmB, err := realmSvc.Create(ctx, nil, inbound.CreateRealmParams{Slug: "av-b-" + uuid.NewV4().String()[:8], DisplayName: "Avatar B"})
	if err != nil {
		t.Fatal(err)
	}

	publishWithAvatar := func(realmID uuid.UUID) identityentity.SchemaVersion {
		draft, err := idSvc.CreateSchemaDraft(ctx, realmID, nil, identityentity.SchemaDefinition{
			Attributes: []identityentity.AttributeDefinition{
				{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, VisibleToUser: true, EditableByUser: true},
				{Name: "avatar", Label: "Foto de perfil", Type: identityentity.TypeAvatar, VisibleToUser: true, EditableByUser: true},
			},
		})
		if err != nil {
			t.Fatalf("CreateSchemaDraft: %v", err)
		}
		pub, _, err := idSvc.PublishSchema(ctx, realmID, nil, draft.VersionNumber)
		if err != nil {
			t.Fatalf("PublishSchema: %v", err)
		}
		return pub
	}
	pubA := publishWithAvatar(realmA.ID)
	publishWithAvatar(realmB.ID)

	// 1. Atomic creation with avatar (normalized to 256x256 PNG).
	userA, err := idSvc.CreateUserWithOptions(ctx, realmA.ID, "self_registration", nil,
		map[string]any{"email": "ana@example.com"}, "", inbound.CreateUserOptions{RawAvatar: avatarPNG(t, 400, 300, 0x42)})
	if err != nil {
		t.Fatalf("CreateUserWithOptions with avatar: %v", err)
	}
	if userA.Avatar == nil || len(userA.Avatar.SHA256) != 64 {
		t.Fatalf("expected userA to have avatar digest, got %+v", userA.Avatar)
	}
	stored, err := idSvc.GetUserAvatar(ctx, realmA.ID, userA.ID)
	if err != nil || stored.Width != 256 || stored.Height != 256 || stored.SHA256 != userA.Avatar.SHA256 {
		t.Fatalf("GetUserAvatar: err=%v stored=%+v", err, stored)
	}

	// 2. RLS fail-closed: without realm context -> 0 rows; from realmB -> ErrAvatarNotFound.
	var noCtxCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_avatars`).Scan(&noCtxCount); err != nil {
		t.Fatalf("query user_avatars without context: %v", err)
	}
	if noCtxCount != 0 {
		t.Fatalf("RLS fail-closed violated on user_avatars: got %d rows", noCtxCount)
	}
	if _, err := idSvc.GetUserAvatar(ctx, realmB.ID, userA.ID); !errors.Is(err, identityentity.ErrAvatarNotFound) {
		t.Fatalf("cross-realm GetUserAvatar must fail with ErrAvatarNotFound, got %v", err)
	}

	// 3. Replace avatar: bumps version, replaces single row without orphans, and records audit event.
	firstSHA := userA.Avatar.SHA256
	userA, err = idSvc.SetUserAvatar(ctx, realmA.ID, auditentity.ActorUser, &userA.ID, userA.ID, userA.Version, avatarPNG(t, 128, 128, 0xBB), true)
	if err != nil {
		t.Fatalf("SetUserAvatar replace: %v", err)
	}
	if userA.Avatar == nil || userA.Avatar.SHA256 == firstSHA || userA.Version != 2 {
		t.Fatalf("unexpected replaced userA: %+v", userA)
	}
	if _, err := idSvc.SetUserAvatar(ctx, realmA.ID, auditentity.ActorUser, &userA.ID, userA.ID, 1, avatarPNG(t, 128, 128, 0xCC), true); !errors.Is(err, identityentity.ErrUserConflict) {
		t.Fatalf("expected ErrUserConflict on stale version, got %v", err)
	}

	// 4. Removing the avatar attribute from the schema succeeds without blocking existing users.
	emailAttr := pubA.Definition.Attributes[0]
	draftDisable, err := idSvc.CreateSchemaDraft(ctx, realmA.ID, nil, identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{emailAttr},
	})
	if err != nil {
		t.Fatalf("CreateSchemaDraft disable avatar: %v", err)
	}
	if _, _, err := idSvc.PublishSchema(ctx, realmA.ID, nil, draftDisable.VersionNumber); err != nil {
		t.Fatalf("PublishSchema removing avatar attribute must not block: %v", err)
	}
	// Reload userA because schema publication bumped version.
	userA, err = idSvc.GetUser(ctx, realmA.ID, userA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idSvc.SetUserAvatar(ctx, realmA.ID, auditentity.ActorUser, &userA.ID, userA.ID, userA.Version, avatarPNG(t, 128, 128, 0xDD), true); !errors.Is(err, identityentity.ErrAvatarNotEnabled) {
		t.Fatalf("expected ErrAvatarNotEnabled after removing avatar attribute, got %v", err)
	}

	// 5. Deleting the user cascades to user_avatars cleanly.
	if err := idSvc.DeleteUser(ctx, realmA.ID, auditentity.ActorAdministrator, nil, userA.ID, userA.Version); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	var remaining int
	if err := database.WithinRealmTx(ctx, pool, realmA.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM user_avatars WHERE realm_id = $1 AND user_id = $2`, realmA.ID, userA.ID).Scan(&remaining)
	}); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expected ON DELETE CASCADE to remove user_avatars row, found %d", remaining)
	}
}
