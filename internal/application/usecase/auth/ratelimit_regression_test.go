package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"golang.org/x/time/rate"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type unavailableLimiter struct{}

func (unavailableLimiter) Allow(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) (outbound.RateLimitDecision, error) {
	return outbound.RateLimitDecision{}, outbound.ErrRateLimitUnavailable
}

func (unavailableLimiter) Refund(context.Context, outbound.RateLimitPolicy, uuid.UUID, ...outbound.RateLimitSubject) error {
	return outbound.ErrRateLimitUnavailable
}

func setupRegressionAuthService(t *testing.T, rl outbound.RateLimiter) (*Service, *RecoveryService, *identityusecase.Service, realmentity.Realm) {
	t.Helper()
	ctx := context.Background()
	idRepo := newMemIdentityRepo()
	authRepo := newMemAuthRepo(idRepo)
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 4)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	auditSvc := auditusecase.NewService(&fakes.AuditRepository{})
	idSvc := identityusecase.NewService(idRepo, hasher, indexHasher, nil, nil, nil, nil)

	realm := realmentity.Realm{
		ID:          uuid.NewV7(),
		Slug:        "corp",
		DisplayName: "Corp",
		Status:      realmentity.StatusActive,
		Settings:    realmentity.DefaultSettings(),
	}
	realm.Settings.PasswordResetEnabled = true
	realm.Settings.RecoveryEmailAttribute = "email"

	// Published before ADR-0016, with several login identifiers: such schemas keep working.
	legacy, err := identityentity.PrepareAndCompile(identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, VisibleToUser: true},
			{Name: "cpf", Label: "CPF", Type: identityentity.TypeCPF, Required: false, Unique: true, Sensitive: true, LoginIdentifier: true, VisibleToUser: true},
			{Name: "phone", Label: "Telefone", Type: identityentity.TypePhone, Required: false, Unique: true, LoginIdentifier: true, VisibleToUser: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := idRepo.CreateSchemaDraft(ctx, realm.ID, legacy.Definition, legacy.JSONSchemaRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idRepo.PublishSchema(ctx, realm.ID, draft.VersionNumber, 0, nil); err != nil {
		t.Fatal(err)
	}

	authSvc := NewService(ServiceDeps{
		Repo:        authRepo,
		Identity:    idSvc,
		Hasher:      hasher,
		Audit:       auditSvc,
		RateLimiter: rl,
	})
	recSvc := NewRecoveryService(RecoveryDeps{
		Tokens:      newMemActionTokenRepo(),
		Identity:    idSvc,
		Hasher:      hasher,
		Notifier:    &captureNotifier{},
		RateLimiter: rl,
		Audit:       auditSvc,
		PublicBase:  "https://sso.example.com",
	})
	return authSvc, recSvc, idSvc, realm
}

func TestRegression_CorporateNAT_FiftyUsersSameIP_ZeroBlocked(t *testing.T) {
	ml, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	authSvc, _, idSvc, rl := setupRegressionAuthService(t, ml)
	ctx := context.Background()
	const corpNAT = "203.0.113.10"

	// 50 legitimate employees share the exact same office NAT IP and sign in simultaneously.
	for i := range 50 {
		email := fmt.Sprintf("emp%02d@corp.test", i)
		pw := "OfficeStrongPass!2026"
		if _, err := idSvc.CreateUserWithOptions(ctx, rl.ID, "admin", nil, map[string]any{"email": email}, pw, inbound.CreateUserOptions{EmailVerified: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := authSvc.AuthenticatePassword(ctx, rl, email, pw, corpNAT, "ua"); err != nil {
			t.Fatalf("employee %d on corporate NAT blocked unexpectedly: %v", i, err)
		}
	}
}

func TestRegression_AntiThirdPartyLockout_And_CrossEndpointIsolation(t *testing.T) {
	ml, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	authSvc, recSvc, idSvc, rl := setupRegressionAuthService(t, ml)
	ctx := context.Background()

	const pw = "VictimStrongPass!2026"
	if _, err := idSvc.CreateUserWithOptions(ctx, rl.ID, "admin", nil, map[string]any{"email": "alice@corp.test"}, pw, inbound.CreateUserOptions{EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := idSvc.CreateUserWithOptions(ctx, rl.ID, "admin", nil, map[string]any{"email": "bob@corp.test"}, pw, inbound.CreateUserOptions{EmailVerified: true}); err != nil {
		t.Fatal(err)
	}

	// 1. Attacker from 198.51.100.66 exhausts (ip, alice) = 5 failures.
	for range 5 {
		_, err := authSvc.AuthenticatePassword(ctx, rl, "alice@corp.test", "wrong-password-1234", "198.51.100.66", "ua")
		if !errors.Is(err, authentity.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials, got %v", err)
		}
	}
	// 6th attempt from attacker IP is blocked with dynamic Retry-After > 0.
	_, err = authSvc.AuthenticatePassword(ctx, rl, "alice@corp.test", "wrong-password-1234", "198.51.100.66", "ua")
	if !errors.Is(err, authentity.ErrRateLimited) || authentity.RetryAfterFrom(err) <= 0 {
		t.Fatalf("expected ErrRateLimited with positive RetryAfter for attacker IP, got %v", err)
	}
	// Alice from her own clean IP 203.0.113.50 logs in cleanly (NOT locked out by third party!).
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@corp.test", pw, "203.0.113.50", "ua"); err != nil {
		t.Fatalf("victim Alice on clean IP was locked out by attacker: %v", err)
	}
	// Bob sharing the exact same IP as the attacker logs in cleanly (NAT isolation!).
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "bob@corp.test", pw, "198.51.100.66", "ua"); err != nil {
		t.Fatalf("Bob on same IP as attacker was blocked: %v", err)
	}

	// 2. Exhausting forgot-password IP limit (15) on a NAT IP MUST NOT block login on that IP.
	const natIP = "203.0.113.88"
	for i := range 15 {
		if err := recSvc.RequestPasswordReset(ctx, rl, fmt.Sprintf("nobody%d@corp.test", i), natIP, ""); err != nil {
			t.Fatalf("reset %d unexpected err: %v", i, err)
		}
	}
	recSvc.waitIdle()
	if err := recSvc.RequestPasswordReset(ctx, rl, "extra@corp.test", natIP, ""); !errors.Is(err, authentity.ErrRateLimited) {
		t.Fatalf("expected forgot-password to be rate limited on 16th request, got %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "bob@corp.test", pw, natIP, "ua"); err != nil {
		t.Fatalf("login on NAT IP must remain unaffected after forgot-password flood, got %v", err)
	}
}

func TestRegression_MultiIdentifierRotation_CappedByCanonicalUserID(t *testing.T) {
	cat := ratelimit.DefaultCatalog()
	cat.Policies[outbound.PolicyAuthLoginFail] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPID: {Rate: rate.Limit(1.0 / 300.0), Burst: 5},
			outbound.DimID:   {Rate: rate.Limit(1.0 / 300.0), Burst: 10},
		},
	}
	cat.Policies[outbound.PolicyAuthLoginFailUser] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimUser: {Rate: rate.Limit(1.0 / 300.0), Burst: 6},
		},
	}
	ml, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	authSvc, _, idSvc, rl := setupRegressionAuthService(t, ml)
	ctx := context.Background()

	_, err = idSvc.CreateUserWithOptions(ctx, rl.ID, "admin", nil, map[string]any{
		"email": "multi@corp.test",
		"cpf":   "52998224725",
		"phone": "+5511987654321",
	}, "MultiStrongPass!2026", inbound.CreateUserOptions{EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}

	// Rotating across email, CPF, and phone from distinct IPs must stop at canonical user_id burst=6 (NOT 3*10=30).
	ids := []string{"multi@corp.test", "529.982.247-25", "+55 (11) 98765-4321"}
	invalidCount := 0
	rateLimitedCount := 0
	for i := range 9 {
		_, err := authSvc.AuthenticatePassword(ctx, rl, ids[i%3], "wrong-pass-0000", fmt.Sprintf("198.51.100.%d", i+1), "ua")
		switch {
		case errors.Is(err, authentity.ErrInvalidCredentials):
			invalidCount++
		case errors.Is(err, authentity.ErrRateLimited):
			rateLimitedCount++
		default:
			t.Fatalf("attempt %d unexpected err: %v", i+1, err)
		}
	}
	if invalidCount != 6 || rateLimitedCount != 3 {
		t.Fatalf("expected 6 invalid / 3 rate-limited via canonical user_id, got %d / %d", invalidCount, rateLimitedCount)
	}
}

func TestRegression_ConcurrentBruteForce_EliminatesPeekVerifyConsumeRace(t *testing.T) {
	ml, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	authSvc, _, idSvc, rl := setupRegressionAuthService(t, ml)
	ctx := context.Background()
	if _, err := idSvc.CreateUserWithOptions(ctx, rl.ID, "admin", nil, map[string]any{"email": "race@corp.test"}, "RaceStrongPass!2026", inbound.CreateUserOptions{EmailVerified: true}); err != nil {
		t.Fatal(err)
	}

	const goroutines = 30
	var invalid, limited atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := authSvc.AuthenticatePassword(ctx, rl, "race@corp.test", "wrong-password-1234", "198.51.100.77", "ua")
			switch {
			case errors.Is(err, authentity.ErrInvalidCredentials):
				invalid.Add(1)
			case errors.Is(err, authentity.ErrRateLimited):
				limited.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	// Exactly 5 (ip_id burst) reach Argon2id; the remaining 25 are rejected BEFORE Argon2id!
	if invalid.Load() != 5 || limited.Load() != 25 {
		t.Fatalf("Peek->Verify->Consume race detected: expected 5 invalid / 25 limited, got %d / %d", invalid.Load(), limited.Load())
	}
}

func TestRegression_StoreUnavailable_MapsToDistinctFailClosedError(t *testing.T) {
	authSvc, _, _, rl := setupRegressionAuthService(t, unavailableLimiter{})
	_, err := authSvc.AuthenticatePassword(context.Background(), rl, "any@corp.test", "any-pass-123456", "203.0.113.1", "ua")
	if !errors.Is(err, authentity.ErrRateLimitUnavailable) {
		t.Fatalf("expected ErrRateLimitUnavailable on store failure, got %v", err)
	}
	if errors.Is(err, authentity.ErrRateLimited) {
		t.Fatal("infrastructure failure must NOT masquerade as ErrRateLimited (429)")
	}
}

func TestRegression_LockedAccountDoesNotRefundAndIntermediateFailurePreservesLimit(t *testing.T) {
	now := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	ml, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	authSvc, _, idSvc, rl := setupRegressionAuthService(t, ml)
	ctx := context.Background()

	// Create a user with a known valid password and disable the account.
	lockedUser, err := idSvc.CreateUserWithOptions(ctx, rl.ID, "test", nil,
		map[string]any{"email": "locked@corp.test"},
		"ValidPass-Locked-123!",
		inbound.CreateUserOptions{EmailVerified: true},
	)
	if err != nil {
		t.Fatalf("create locked user: %v", err)
	}
	if _, err := idSvc.DisableUser(ctx, rl.ID, nil, lockedUser.ID, lockedUser.Version); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	// 5 attempts with the VALID password against a disabled account must NOT refund -> 6th hits 429!
	for i := range 5 {
		_, err := authSvc.AuthenticatePassword(ctx, rl, "locked@corp.test", "ValidPass-Locked-123!", "198.51.100.77", "ua")
		if !errors.Is(err, authentity.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials for disabled account, got %v", i+1, err)
		}
	}
	_, err = authSvc.AuthenticatePassword(ctx, rl, "locked@corp.test", "ValidPass-Locked-123!", "198.51.100.77", "ua")
	if !errors.Is(err, authentity.ErrRateLimited) {
		t.Fatalf("disabled account must not refund failure tokens (expected ErrRateLimited on 6th), got %v", err)
	}

	// Intermediate failure (user exists, missing password credential) also must NOT refund -> 6th hits 429!
	if _, err := idSvc.CreateUserWithOptions(ctx, rl.ID, "test", nil,
		map[string]any{"email": "nopwd@corp.test"},
		"",
		inbound.CreateUserOptions{EmailVerified: true},
	); err != nil {
		t.Fatalf("create passwordless user: %v", err)
	}

	for i := range 5 {
		_, err := authSvc.AuthenticatePassword(ctx, rl, "nopwd@corp.test", "any-pass-123456", "198.51.100.78", "ua")
		if !errors.Is(err, authentity.ErrInvalidCredentials) {
			t.Fatalf("missing-cred attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	_, err = authSvc.AuthenticatePassword(ctx, rl, "nopwd@corp.test", "any-pass-123456", "198.51.100.78", "ua")
	if !errors.Is(err, authentity.ErrRateLimited) {
		t.Fatalf("intermediate credential lookup failure must preserve consumed tokens, got %v", err)
	}
}
