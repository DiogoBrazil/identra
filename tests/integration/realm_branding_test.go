package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/imaging"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/migrations"
)

func brandingPNG(t *testing.T, w, h int, shade uint8) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: shade, G: uint8(x), B: uint8(y), A: 0xC0})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestPostgreSQL19RealmBrandingPersistenceRLSAndCascade covers subtitle and logo persistence,
// replacement without orphans, fail-closed RLS on realm_logos and removal with the realm.
func TestPostgreSQL19RealmBrandingPersistenceRLSAndCascade(t *testing.T) {
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	if appDSN == "" {
		t.Skip("IDENTRA_TEST_DATABASE_URL not set; skipping PostgreSQL 19 realm branding test")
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

	cipher, err := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := auditusecase.NewService(postgres.NewAuditRepository(pool))
	svc := realmusecase.NewService(postgres.NewRealmRepository(pool), cryptoadapter.NewES256KeyGenerator(cipher),
		postgres.NewTxManager(pool), auditSvc, nil, realmusecase.WithLogoSanitizer(imaging.NewLogoSanitizer()))

	realmA, err := svc.Create(ctx, nil, inbound.CreateRealmParams{Slug: "brand-a-" + uuid.NewV4().String()[:8], DisplayName: "Brand A", Subtitle: "  Portal   A "})
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	realmB, err := svc.Create(ctx, nil, inbound.CreateRealmParams{Slug: "brand-b-" + uuid.NewV4().String()[:8], DisplayName: "Brand B"})
	if err != nil {
		t.Fatalf("create B: %v", err)
	}
	if realmA.Subtitle != "Portal A" || realmA.Logo != nil || realmB.Subtitle != "" {
		t.Fatalf("unexpected new realms: %+v / %+v", realmA, realmB)
	}

	// Subtitle update persists, and the database refuses an over-long value written directly.
	sub := "Área do cliente"
	realmA, err = svc.Update(ctx, auditentity.ActorAdministrator, nil, outbound.RealmUpdateParams{ID: realmA.ID, ExpectedVersion: realmA.Version, Subtitle: &sub})
	if err != nil {
		t.Fatalf("update subtitle: %v", err)
	}
	if got, _ := svc.GetBySlug(ctx, realmA.Slug); got.Subtitle != sub {
		t.Fatalf("subtitle not persisted: %q", got.Subtitle)
	}
	if _, err := pool.Exec(ctx, `UPDATE realms SET subtitle = $1 WHERE id = $2`, strings.Repeat("x", 61), realmA.ID); err == nil {
		t.Fatal("the database must enforce the 60-character subtitle limit")
	}

	// Upload, then replace: one row, new digest, version bumps.
	realmA, err = svc.SetLogo(ctx, auditentity.ActorAdministrator, nil, realmA.ID, realmA.Version, brandingPNG(t, 128, 64, 10))
	if err != nil {
		t.Fatalf("SetLogo: %v", err)
	}
	first := realmA.Logo.SHA256
	realmA, err = svc.SetLogo(ctx, auditentity.ActorAdministrator, nil, realmA.ID, realmA.Version, brandingPNG(t, 96, 96, 200))
	if err != nil {
		t.Fatalf("replace logo: %v", err)
	}
	if realmA.Logo == nil || realmA.Logo.SHA256 == first {
		t.Fatal("replacing must change the digest")
	}
	got, err := svc.GetBySlug(ctx, realmA.Slug)
	if err != nil || got.Logo == nil || got.Logo.SHA256 != realmA.Logo.SHA256 {
		t.Fatalf("logo digest not persisted: %+v, %v", got.Logo, err)
	}
	logo, err := svc.GetLogo(ctx, realmA.ID)
	if err != nil || logo.ContentType != "image/png" || logo.Width != 96 || logo.Height != 96 {
		t.Fatalf("GetLogo: %+v, %v", logo, err)
	}
	if _, err := svc.SetLogo(ctx, auditentity.ActorAdministrator, nil, realmA.ID, realmA.Version-1, brandingPNG(t, 64, 64, 1)); !errors.Is(err, realmentity.ErrRealmConflict) {
		t.Fatalf("stale version: expected ErrRealmConflict, got %v", err)
	}
	if _, err := svc.SetLogo(ctx, auditentity.ActorAdministrator, nil, realmA.ID, realmA.Version, []byte(`<svg onload="alert(1)"/>`)); !errors.Is(err, realmentity.ErrUnsupportedLogoFormat) {
		t.Fatalf("svg: expected ErrUnsupportedLogoFormat, got %v", err)
	}

	// Isolation: B has no logo, A's logo is invisible without or with another realm's context.
	if _, err := svc.GetLogo(ctx, realmB.ID); !errors.Is(err, realmentity.ErrLogoNotFound) {
		t.Fatalf("realm B: expected ErrLogoNotFound, got %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM realm_logos`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("RLS fail-closed: expected 0 logos without context, got %d (%v)", n, err)
	}
	err = database.WithinRealmTx(ctx, pool, realmB.ID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM realm_logos WHERE realm_id = $1`, realmA.ID).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("realm B context sees realm A's logo")
		}
		_, insErr := tx.Exec(ctx, `UPDATE realm_logos SET data = '\x00' WHERE realm_id = $1`, realmA.ID)
		return insErr
	})
	if err != nil {
		t.Fatalf("cross-realm update: %v", err)
	}
	err = database.WithinRealmTx(ctx, pool, realmB.ID, func(tx pgx.Tx) error {
		_, insErr := tx.Exec(ctx, `INSERT INTO realm_logos (realm_id, content_type, data, sha256) VALUES ($1, 'image/png', '\x01', repeat('a', 64))`, realmA.ID)
		return insErr
	})
	if err == nil {
		t.Fatal("RLS must refuse writing realm A's logo from realm B's context")
	}
	if l, _ := svc.GetLogo(ctx, realmA.ID); l.SHA256 != realmA.Logo.SHA256 {
		t.Fatal("realm A's logo was changed from another realm")
	}

	// Audit trail.
	events, err := auditSvc.List(ctx, auditentity.ListFilter{RealmID: &realmA.ID, Limit: 50})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	seen := map[string]int{}
	for _, ev := range events {
		seen[ev.EventType]++
	}
	if seen["realm.logo.updated"] != 2 || seen["realm.updated"] != 1 {
		t.Fatalf("unexpected audit events: %v", seen)
	}

	// Removal restores the default and leaves no row; removal twice is reported.
	realmA, err = svc.RemoveLogo(ctx, auditentity.ActorAdministrator, nil, realmA.ID, realmA.Version)
	if err != nil || realmA.Logo != nil {
		t.Fatalf("RemoveLogo: %+v, %v", realmA.Logo, err)
	}
	if _, err := svc.GetLogo(ctx, realmA.ID); !errors.Is(err, realmentity.ErrLogoNotFound) {
		t.Fatalf("removed logo still stored: %v", err)
	}
	if _, err := svc.RemoveLogo(ctx, auditentity.ActorAdministrator, nil, realmA.ID, realmA.Version); !errors.Is(err, realmentity.ErrLogoNotFound) {
		t.Fatalf("second removal: expected ErrLogoNotFound, got %v", err)
	}

	// Deleting the realm deletes its logo (ON DELETE CASCADE), leaving no orphan.
	realmB, err = svc.SetLogo(ctx, auditentity.ActorAdministrator, nil, realmB.ID, realmB.Version, brandingPNG(t, 64, 64, 50))
	if err != nil {
		t.Fatalf("SetLogo B: %v", err)
	}
	realmB, err = svc.Disable(ctx, nil, realmB.ID, realmB.Version)
	if err != nil {
		t.Fatalf("disable B: %v", err)
	}
	if err := svc.Delete(ctx, nil, realmB.ID, realmB.Version); err != nil {
		t.Fatalf("delete B: %v", err)
	}
	err = database.WithinRealmTx(ctx, pool, realmB.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM realm_logos WHERE realm_id = $1`, realmB.ID).Scan(&n)
	})
	if err != nil || n != 0 {
		t.Fatalf("orphan logo after realm deletion: %d (%v)", n, err)
	}
}

// TestPostgreSQL19RealmBrandingMigrationKeepsExistingRealms moves the database back before
// migration 17, writes a realm the old way (logo inside the theme JSON), and migrates again:
// the realm keeps working, gets no subtitle, and its logo moves to realm_logos.
func TestPostgreSQL19RealmBrandingMigrationKeepsExistingRealms(t *testing.T) {
	migDSN := os.Getenv("IDENTRA_TEST_MIGRATOR_DATABASE_URL")
	appDSN := os.Getenv("IDENTRA_TEST_DATABASE_URL")
	if migDSN == "" || appDSN == "" {
		t.Skip("migrator and app DSNs not set; skipping realm branding migration test")
	}
	ctx := context.Background()
	if err := database.Migrate(ctx, migDSN); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	migPool, err := database.NewPool(ctx, migDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer migPool.Close()
	sqlDB := stdlib.OpenDBFromPool(migPool)
	defer func() { _ = sqlDB.Close() }()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := provider.Up(ctx); err != nil {
			t.Errorf("restore migrations: %v", err)
		}
	}()

	if _, err := provider.DownTo(ctx, 16); err != nil {
		t.Fatalf("down to 16: %v", err)
	}
	legacyLogo := brandingPNG(t, 40, 40, 90)
	plainID, logoID := uuid.NewV7(), uuid.NewV7()
	suffix := uuid.NewV4().String()[:8]
	if _, err := migPool.Exec(ctx, `
		INSERT INTO realms (id, slug, display_name, status, settings, theme) VALUES
		($1, $2, 'Legacy plain', 'active', '{}', '{"primary_color":"#123456"}'),
		($3, $4, 'Legacy logo', 'active', '{}', jsonb_build_object('primary_color', '#654321', 'logo_mime', 'image/png', 'logo_base64', $5::text))
	`, plainID, "legacy-plain-"+suffix, logoID, "legacy-logo-"+suffix, base64.StdEncoding.EncodeToString(legacyLogo)); err != nil {
		t.Fatalf("insert legacy realms: %v", err)
	}
	defer func() {
		_, _ = migPool.Exec(context.Background(), `DELETE FROM realms WHERE id = ANY($1)`, []uuid.UUID{plainID, logoID})
	}()

	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}

	pool, err := database.NewPool(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := postgres.NewRealmRepository(pool)

	plain, err := repo.GetByID(ctx, plainID)
	if err != nil || plain.Subtitle != "" || plain.Logo != nil || plain.Theme.PrimaryColor != "#123456" {
		t.Fatalf("legacy realm without logo: %+v, %v", plain, err)
	}
	withLogo, err := repo.GetByID(ctx, logoID)
	if err != nil || withLogo.Subtitle != "" || withLogo.Logo == nil || withLogo.Theme.PrimaryColor != "#654321" {
		t.Fatalf("legacy realm with logo: %+v, %v", withLogo, err)
	}
	logo, err := repo.GetLogo(ctx, logoID)
	if err != nil || !bytes.Equal(logo.Data, legacyLogo) || logo.SHA256 != withLogo.Logo.SHA256 {
		t.Fatalf("legacy logo not migrated: %v", err)
	}
	var leftover bool
	if err := migPool.QueryRow(ctx, `SELECT theme ? 'logo_base64' OR theme ? 'logo_mime' FROM realms WHERE id = $1`, logoID).Scan(&leftover); err != nil || leftover {
		t.Fatalf("theme still carries the logo (%v)", err)
	}

	// Down puts the logo back into the theme, so a rollback does not lose it.
	if _, err := provider.DownTo(ctx, 16); err != nil {
		t.Fatalf("down again: %v", err)
	}
	var restored string
	if err := migPool.QueryRow(ctx, `SELECT theme->>'logo_base64' FROM realms WHERE id = $1`, logoID).Scan(&restored); err != nil {
		t.Fatalf("read restored theme: %v", err)
	}
	if decoded, _ := base64.StdEncoding.DecodeString(restored); !bytes.Equal(decoded, legacyLogo) {
		t.Fatal("down migration did not restore the logo into the theme")
	}
}
