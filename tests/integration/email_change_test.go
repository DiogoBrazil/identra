package integration

import (
	"context"
	"errors"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"
	"uuid"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

type pgCaptureEmailChangeNotifier struct {
	mu           sync.Mutex
	confirmLinks []string
	cancelLinks  []string
	approveLinks []string
	completedTo  []string
}

func (c *pgCaptureEmailChangeNotifier) EnqueueEmailChangeConfirm(_ context.Context, _ uuid.UUID, _, link, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.confirmLinks = append(c.confirmLinks, link)
	return nil
}

func (c *pgCaptureEmailChangeNotifier) EnqueueEmailChangeNotice(_ context.Context, _ uuid.UUID, _, _, approveLink, cancelLink, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancelLinks = append(c.cancelLinks, cancelLink)
	c.approveLinks = append(c.approveLinks, approveLink)
	return nil
}

func (c *pgCaptureEmailChangeNotifier) EnqueueEmailChangeCompleted(_ context.Context, _ uuid.UUID, oldEmail, _, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.completedTo = append(c.completedTo, oldEmail)
	return nil
}

func TestPostgreSQL19EmailChangeConcurrencyRLSAndSessionRevocation(t *testing.T) {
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
	idRepo := postgres.NewIdentityRepository(pool)
	identities := identityusecase.NewService(idRepo, hasher, indexHasher, txManager, events, nil, nil)
	authSvc := authusecase.NewService(authusecase.ServiceDeps{
		Repo:     postgres.NewAuthRepository(pool),
		Identity: identities,
		Hasher:   hasher,
		Tx:       txManager,
		Audit:    events,
	})
	notifier := &pgCaptureEmailChangeNotifier{}
	ecSvc := authusecase.NewEmailChangeService(authusecase.EmailChangeDeps{
		Repo:        postgres.NewEmailChangeRepository(pool),
		Identity:    identities,
		Auth:        authSvc,
		IndexHasher: indexHasher,
		Notifier:    notifier,
		Tx:          txManager,
		Audit:       events,
		PublicBase:  "https://id.example.test",
	})

	createRealm := func(prefix string) realmentity.Realm {
		rl, err := realms.Create(ctx, nil, inbound.CreateRealmParams{
			Slug:        prefix + "-" + uuid.NewV4().String()[:8],
			DisplayName: "Realm " + prefix,
		})
		if err != nil {
			t.Fatal(err)
		}
		draft, err := identities.CreateSchemaDraft(ctx, rl.ID, nil, identityentity.SchemaDefinition{
			Attributes: []identityentity.AttributeDefinition{
				{Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
				{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: true, VisibleToUser: true},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := identities.PublishSchema(ctx, rl.ID, nil, draft.VersionNumber); err != nil {
			t.Fatal(err)
		}
		settings := rl.Settings
		settings.RecoveryEmailAttribute = "email"
		settings.EmailChangeCurrentConfirmation = realmentity.EmailChangeConfirmationNever
		rl, err = realms.Update(ctx, "administrator", nil, outbound.RealmUpdateParams{
			ID:              rl.ID,
			ExpectedVersion: rl.Version,
			Settings:        &settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rl
	}

	rlA := createRealm("ec-a")
	rlB := createRealm("ec-b")

	// Seed two verified users in realm A
	u1, err := identities.CreateUser(ctx, rlA.ID, "administrator", nil, map[string]any{"name": "U1", "email": "u1@example.test"}, "user1-strong-password-15")
	if err != nil {
		t.Fatal(err)
	}
	u1, _ = identities.SetEmailVerified(ctx, rlA.ID, "administrator", nil, u1.ID, true)
	u2, err := identities.CreateUser(ctx, rlA.ID, "administrator", nil, map[string]any{"name": "U2", "email": "u2@example.test"}, "user2-strong-password-15")
	if err != nil {
		t.Fatal(err)
	}
	u2, _ = identities.SetEmailVerified(ctx, rlA.ID, "administrator", nil, u2.ID, true)

	s1a, err := authSvc.AuthenticatePassword(ctx, rlA, "u1@example.test", "user1-strong-password-15", "10.0.0.1", "ua1")
	if err != nil {
		t.Fatal(err)
	}
	s1b, err := authSvc.AuthenticatePassword(ctx, rlA, "u1@example.test", "user1-strong-password-15", "10.0.0.2", "ua2")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := authSvc.AuthenticatePassword(ctx, rlA, "u2@example.test", "user2-strong-password-15", "10.0.0.3", "ua3")
	if err != nil {
		t.Fatal(err)
	}

	// Both users request the exact same target email in realm A
	if _, err := ecSvc.RequestChange(ctx, rlA, s1a.Session, u1, "race@example.test", "user1-strong-password-15", "", "10.0.0.1"); err != nil {
		t.Fatalf("u1 request: %v", err)
	}
	tok1, _ := url.Parse(notifier.confirmLinks[len(notifier.confirmLinks)-1])
	if _, err := ecSvc.RequestChange(ctx, rlA, s2.Session, u2, "race@example.test", "user2-strong-password-15", "", "10.0.0.3"); err != nil {
		t.Fatalf("u2 request: %v", err)
	}
	tok2, _ := url.Parse(notifier.confirmLinks[len(notifier.confirmLinks)-1])

	// Cross-realm RLS check: token from realm A must be invisible/invalid in realm B
	if _, err := ecSvc.InspectConfirmToken(ctx, rlB, tok1.Query().Get("token")); !errors.Is(err, authentity.ErrActionTokenInvalid) {
		t.Fatalf("cross-realm token inspect must fail, got %v", err)
	}

	// Concurrent confirmation in PostgreSQL: exactly 1 succeeds and 1 gets ErrDuplicateAttribute (23505)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	s1aID := s1a.Session.ID
	s2ID := s2.Session.ID
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[0] = ecSvc.CompleteChange(ctx, rlA, tok1.Query().Get("token"), &s1aID)
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = ecSvc.CompleteChange(ctx, rlA, tok2.Query().Get("token"), &s2ID)
	}()
	wg.Wait()

	okCount, dupCount := 0, 0
	for _, e := range errs {
		if e == nil {
			okCount++
		} else if errors.Is(e, identityentity.ErrDuplicateAttribute) {
			dupCount++
		} else {
			t.Fatalf("unexpected concurrent error: %v", e)
		}
	}
	if okCount != 1 || dupCount != 1 {
		t.Fatalf("expected 1 success and 1 duplicate under PostgreSQL concurrency, got ok=%d dup=%d errs=%v", okCount, dupCount, errs)
	}

	// If u1 won, s1a is preserved and s1b is revoked; u2 kept its original email intact
	if errs[0] == nil {
		if _, _, err := authSvc.ValidateSession(ctx, rlA, s1a.RawSessionToken); err != nil {
			t.Fatalf("requesting session s1a must be preserved: %v", err)
		}
		if _, _, err := authSvc.ValidateSession(ctx, rlA, s1b.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
			t.Fatalf("other session s1b must be revoked: %v", err)
		}
		u2After, _ := identities.GetUser(ctx, rlA.ID, u2.ID)
		if u2After.Attributes["email"] != "u2@example.test" {
			t.Fatalf("losing user email must remain intact, got %v", u2After.Attributes["email"])
		}
	}
}
