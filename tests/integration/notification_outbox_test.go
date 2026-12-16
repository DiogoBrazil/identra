package integration

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	notifyusecase "github.com/DiogoBrazil/identra/internal/application/usecase/notify"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

type recordingSender struct {
	mu   sync.Mutex
	sent []string
}

func (s *recordingSender) SendSMTP(_ context.Context, recipient, _, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, recipient)
	return nil
}

// TestPostgreSQL19OutboxWorkerDeliversRealmJobs covers the delivery worker, which runs outside any
// realm scope, claiming and completing realm-scoped jobs, while inserts stay realm-isolated.
func TestPostgreSQL19OutboxWorkerDeliversRealmJobs(t *testing.T) {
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

	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	events := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), keyGen, txManager, events, nil)
	rlA, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "outbox-a-" + uuid.NewV4().String()[:8], DisplayName: "Outbox A"})
	if err != nil {
		t.Fatal(err)
	}
	rlB, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "outbox-b-" + uuid.NewV4().String()[:8], DisplayName: "Outbox B"})
	if err != nil {
		t.Fatal(err)
	}

	sender := &recordingSender{}
	svc := notifyusecase.NewService(postgres.NewOutboxRepository(pool), cipher, sender)
	recipient := "outbox-" + uuid.NewV4().String()[:8] + "@example.test"
	if err := svc.EnqueueEmailVerification(ctx, rlA.ID, recipient, "https://id.example.test/verify", "Outbox A", "pt-BR", true); err != nil {
		t.Fatal(err)
	}

	// Other tests may leave due jobs behind; drain until ours is delivered.
	delivered := false
	for i := 0; i < 10 && !delivered; i++ {
		if _, err := svc.ProcessBatch(ctx, 50); err != nil {
			t.Fatalf("ProcessBatch: %v", err)
		}
		sender.mu.Lock()
		for _, r := range sender.sent {
			delivered = delivered || r == recipient
		}
		sender.mu.Unlock()
	}
	if !delivered {
		t.Fatal("worker did not deliver the realm-scoped job")
	}

	var status string
	if err := database.WithinRealmTx(ctx, pool, rlA.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status FROM notification_outbox WHERE realm_id = $1 ORDER BY created_at DESC LIMIT 1`, rlA.ID).Scan(&status)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "sent" {
		t.Fatalf("expected job marked sent, got %q", status)
	}

	// Isolation still holds for inserts: realm A's scope cannot enqueue a job for realm B.
	err = database.WithinRealmTx(ctx, pool, rlA.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO notification_outbox (realm_id, channel, recipient_enc, template, payload_enc)
			VALUES ($1, 'smtp', '\x00', 'email_verification', '\x00')`, rlB.ID)
		return err
	})
	if err == nil {
		t.Fatal("realm scope inserted a job for another realm")
	}

	// Two workers must reserve only one distinct job each, even with more pending work.
	repo := postgres.NewOutboxRepository(pool)
	for range 3 {
		if err := svc.EnqueueEmailVerification(ctx, rlA.ID, recipient, "https://id.example.test/verify", "A", "pt-BR", true); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	first, err := repo.ClaimPending(ctx, now)
	if err != nil || first == nil {
		t.Fatalf("first claim: %v", err)
	}
	var count int
	if err := database.WithinRealmTx(ctx, pool, rlA.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM notification_outbox WHERE realm_id=$1 AND claim_token IS NOT NULL", rlA.ID).Scan(&count)
	}); err != nil || count != 1 {
		t.Fatalf("reserved %d jobs: %v", count, err)
	}
	other := postgres.NewOutboxRepository(pool)
	second, err := other.ClaimPending(ctx, now)
	if err != nil || second == nil || second.ID == first.ID {
		t.Fatalf("second claim: %v", err)
	}
	if err := other.MarkSent(ctx, second.ID, second.ClaimToken, now); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := other.ClaimPending(ctx, now.Add(121*time.Second))
	if err != nil || reclaimed == nil || reclaimed.ID != first.ID || reclaimed.ClaimToken == first.ClaimToken {
		t.Fatalf("reclaim: %v", err)
	}
	if err := repo.MarkSent(ctx, first.ID, first.ClaimToken, now); err == nil {
		t.Fatal("stale worker marked job sent")
	}
	if err := other.MarkSent(ctx, reclaimed.ID, reclaimed.ClaimToken, now); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkRetryOrFailed(ctx, first.ID, first.ClaimToken, 1, now, "pending", "stale"); err == nil {
		t.Fatal("stale worker requeued a sent job")
	}
	if n, err := svc.ProcessBatch(ctx, 25); err != nil || n != 1 {
		t.Fatalf("remaining deliveries: %d %v", n, err)
	}
}
