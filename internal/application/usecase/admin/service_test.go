package admin

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/pquerna/otp/totp"
	"golang.org/x/time/rate"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type memoryAdminRepo struct {
	mu          sync.Mutex
	admins      map[uuid.UUID]adminentity.Administrator
	byEmail     map[string]uuid.UUID
	memberships map[uuid.UUID][]uuid.UUID
	sessions    map[string]adminentity.Session
}

func newMemoryAdminRepo() *memoryAdminRepo {
	return &memoryAdminRepo{
		admins:      make(map[uuid.UUID]adminentity.Administrator),
		byEmail:     make(map[string]uuid.UUID),
		memberships: make(map[uuid.UUID][]uuid.UUID),
		sessions:    make(map[string]adminentity.Session),
	}
}

func (m *memoryAdminRepo) HasAnyGlobalAdmin(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.admins {
		if a.IsGlobalAdmin {
			return true, nil
		}
	}
	return false, nil
}

func (m *memoryAdminRepo) CreateInitialGlobalAdmin(_ context.Context, adm adminentity.Administrator) (adminentity.Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.admins {
		if a.IsGlobalAdmin {
			return adminentity.Administrator{}, adminentity.ErrBootstrapAlreadyDone
		}
	}
	return m.insertAdmin(adm)
}

func (m *memoryAdminRepo) insertAdmin(adm adminentity.Administrator) (adminentity.Administrator, error) {
	if _, ok := m.byEmail[adm.Email]; ok {
		return adminentity.Administrator{}, adminentity.ErrAdminAlreadyExists
	}
	now := time.Now().UTC()
	adm.CreatedAt = now
	adm.UpdatedAt = now
	m.admins[adm.ID] = adm
	m.byEmail[adm.Email] = adm.ID
	return adm, nil
}

func (m *memoryAdminRepo) GetByEmail(_ context.Context, email string) (adminentity.Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byEmail[email]
	if !ok {
		return adminentity.Administrator{}, adminentity.ErrAdminNotFound
	}
	return m.admins[id], nil
}

func (m *memoryAdminRepo) GetByID(_ context.Context, id uuid.UUID) (adminentity.Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.admins[id]
	if !ok {
		return adminentity.Administrator{}, adminentity.ErrAdminNotFound
	}
	return adm, nil
}

func (m *memoryAdminRepo) ListRealmMemberships(_ context.Context, adminID uuid.UUID) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]uuid.UUID(nil), m.memberships[adminID]...), nil
}

func (m *memoryAdminRepo) AssignRealmAdmin(_ context.Context, adminID, realmID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.memberships[adminID] = append(m.memberships[adminID], realmID)
	return nil
}

func (m *memoryAdminRepo) DisableOrDemoteAdmin(_ context.Context, targetID uuid.UUID, disable, demoteGlobal bool) (adminentity.Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.admins[targetID]
	if !ok {
		return adminentity.Administrator{}, adminentity.ErrAdminNotFound
	}
	if target.IsGlobalAdmin && target.Enabled && (disable || demoteGlobal) {
		count := 0
		for _, a := range m.admins {
			if a.IsGlobalAdmin && a.Enabled {
				count++
			}
		}
		if count <= 1 {
			return adminentity.Administrator{}, adminentity.ErrLastGlobalAdmin
		}
	}
	if disable {
		target.Enabled = false
	}
	if demoteGlobal {
		target.IsGlobalAdmin = false
	}
	target.Version++
	m.admins[targetID] = target
	return target, nil
}

func (m *memoryAdminRepo) CreateSession(_ context.Context, session adminentity.Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[string(session.TokenHash)] = session
	return nil
}

func (m *memoryAdminRepo) GetSessionByTokenHash(_ context.Context, tokenHash []byte) (adminentity.Session, adminentity.Administrator, []uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[string(tokenHash)]
	if !ok {
		return adminentity.Session{}, adminentity.Administrator{}, nil, adminentity.ErrSessionNotFound
	}
	adm := m.admins[sess.AdministratorID]
	return sess, adm, append([]uuid.UUID(nil), m.memberships[adm.ID]...), nil
}

func (m *memoryAdminRepo) TouchSession(context.Context, uuid.UUID, time.Time) error { return nil }

func (m *memoryAdminRepo) SavePendingTOTP(_ context.Context, adminID uuid.UUID, secretEnc []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.admins[adminID]
	if !ok {
		return adminentity.ErrAdminNotFound
	}
	adm.TOTPPendingEnc = secretEnc
	m.admins[adminID] = adm
	return nil
}

func (m *memoryAdminRepo) ActivateTOTP(_ context.Context, adminID, sessionID uuid.UUID, confirmedEnc []byte, step int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.admins[adminID]
	if !ok || adm.TOTPPendingEnc == nil || string(adm.TOTPPendingEnc) != string(confirmedEnc) {
		return adminentity.ErrMFANotPending
	}
	adm.TOTPSecretEnc, adm.TOTPPendingEnc, adm.MFAEnabled, adm.TOTPLastTimestep = confirmedEnc, nil, true, step
	m.admins[adminID] = adm
	now := time.Now()
	for k, s := range m.sessions {
		if s.AdministratorID != adminID || s.RevokedAt != nil {
			continue
		}
		if s.ID == sessionID {
			s.MFAVerifiedAt = &now
		} else {
			s.RevokedAt = &now
		}
		m.sessions[k] = s
	}
	return nil
}

func (m *memoryAdminRepo) DisableTOTP(_ context.Context, adminID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm := m.admins[adminID]
	adm.TOTPSecretEnc, adm.TOTPPendingEnc, adm.MFAEnabled, adm.TOTPLastTimestep = nil, nil, false, 0
	m.admins[adminID] = adm
	return nil
}

func (m *memoryAdminRepo) ConsumeTOTPStep(_ context.Context, adminID uuid.UUID, step int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm := m.admins[adminID]
	if step <= adm.TOTPLastTimestep {
		return adminentity.ErrMFACodeReused
	}
	adm.TOTPLastTimestep = step
	m.admins[adminID] = adm
	return nil
}

func (m *memoryAdminRepo) RevokeSession(_ context.Context, sessionID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for k, s := range m.sessions {
		if s.ID == sessionID {
			s.RevokedAt = &now
			m.sessions[k] = s
		}
	}
	return nil
}

func TestBootstrapAndLastGlobalAdminProtection(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAdminRepo()
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	totp := cryptoadapter.NewOTPProvider()
	svc := NewService(repo, hasher, cipher, totp, nil, auditusecase.NewService(&fakes.AuditRepository{}), nil)

	if _, err := svc.BootstrapGlobalAdmin(ctx, "root@example.com", "short"); !errors.Is(err, adminentity.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword for short password, got %v", err)
	}

	root, err := svc.BootstrapGlobalAdmin(ctx, "Root@Example.com", "very-strong-admin-passphrase-123")
	if err != nil {
		t.Fatalf("BootstrapGlobalAdmin: %v", err)
	}
	if root.Email != "root@example.com" || !root.IsGlobalAdmin {
		t.Fatalf("unexpected bootstrapped admin: %+v", root)
	}

	if _, err := svc.BootstrapGlobalAdmin(ctx, "second@example.com", "another-strong-passphrase-123"); !errors.Is(err, adminentity.ErrBootstrapAlreadyDone) {
		t.Fatalf("expected ErrBootstrapAlreadyDone on second bootstrap, got %v", err)
	}

	actor := adminentity.SessionActor{AdminID: root.ID, IsGlobalAdmin: true}
	if _, err := svc.DisableOrDemoteAdmin(ctx, actor, root.ID, true, false); !errors.Is(err, adminentity.ErrLastGlobalAdmin) {
		t.Fatalf("expected ErrLastGlobalAdmin when disabling last global admin, got %v", err)
	}
}

func TestAdminLoginIsRateLimitedPerAccountAndIP(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAdminRepo()
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cat := ratelimit.DefaultCatalog()
	cat.Policies[outbound.PolicyAdminLoginFail] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPID: {Rate: rate.Limit(1.0 / 300.0), Burst: 2},
			outbound.DimID:   {Rate: rate.Limit(1.0 / 300.0), Burst: 3},
		},
	}
	limiter, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, hasher, nil, nil, nil, auditusecase.NewService(&fakes.AuditRepository{}), limiter)
	if _, err := svc.BootstrapGlobalAdmin(ctx, "root@example.com", "very-strong-admin-passphrase-123"); err != nil {
		t.Fatal(err)
	}

	// Attacker exhausts (ip, email)=2 from 203.0.113.4; 3rd from same IP is blocked,
	// while the legitimate admin on a clean IP (198.51.100.1) is NOT locked out!
	for i, email := range []string{"root@example.com", "ROOT@example.com"} {
		if _, err := svc.Authenticate(ctx, email, "wrong-passphrase-0000", "", "203.0.113.4"); !errors.Is(err, adminentity.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, err := svc.Authenticate(ctx, "root@example.com", "wrong-passphrase-0000", "", "203.0.113.4"); !errors.Is(err, adminentity.ErrRateLimited) {
		t.Fatalf("expected attacker IP to be blocked after ip_id burst=2, got %v", err)
	}
	if _, err := svc.Authenticate(ctx, "root@example.com", "very-strong-admin-passphrase-123", "", "198.51.100.1"); err != nil {
		t.Fatalf("legitimate admin on clean IP must succeed (refunded), got %v", err)
	}
	// 3rd distributed failure exhausts DimID=3 -> now blocked across IPs.
	if _, err := svc.Authenticate(ctx, " Root@Example.com ", "wrong-passphrase-0000", "", "198.51.100.2"); !errors.Is(err, adminentity.ErrInvalidCredentials) {
		t.Fatalf("expected 3rd distributed failure to return ErrInvalidCredentials, got %v", err)
	}
	if _, err := svc.Authenticate(ctx, "root@example.com", "very-strong-admin-passphrase-123", "", "198.51.100.3"); !errors.Is(err, adminentity.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited once the distributed account budget is spent, got %v", err)
	}
}

func TestAdminMFAEnrollConfirmReplayAndDisable(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAdminRepo()
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	svc := NewService(repo, hasher, cipher, cryptoadapter.NewOTPProvider(), nil, auditusecase.NewService(&fakes.AuditRepository{}), nil)
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return clock }
	const email, pw = "root@example.com", "very-strong-admin-passphrase-123"
	if _, err := svc.BootstrapGlobalAdmin(ctx, email, pw); err != nil {
		t.Fatal(err)
	}
	login, err := svc.Authenticate(ctx, email, pw, "", "")
	if err != nil {
		t.Fatal(err)
	}
	actor := login.Actor
	code := func() string {
		t.Helper()
		c, err := totp.GenerateCode(secretOf(t, svc, actor), clock)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// A second session opened before the factor exists never proves it.
	other, err := svc.Authenticate(ctx, email, pw, "", "")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.EnrollMFA(ctx, actor, "wrong-passphrase-0000", ""); !errors.Is(err, adminentity.ErrInvalidCredentials) {
		t.Fatalf("enrolling must require the password, got %v", err)
	}
	enrollment, err := svc.EnrollMFA(ctx, actor, pw, "")
	if err != nil || enrollment.Secret == "" || !strings.HasPrefix(enrollment.ProvisioningURI, "otpauth://totp/") {
		t.Fatalf("EnrollMFA: %+v err=%v", enrollment, err)
	}
	if png, err := svc.MFAEnrollmentQR(ctx, actor); err != nil || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("pending enrollment QR must be a PNG, err=%v", err)
	}
	if _, err := svc.Authenticate(ctx, email, pw, "", ""); err != nil {
		t.Fatalf("a pending enrollment must not yet require a code: %v", err)
	}
	if err := svc.ConfirmMFA(ctx, actor, "000000"); !errors.Is(err, adminentity.ErrInvalidMFACode) {
		t.Fatalf("expected ErrInvalidMFACode, got %v", err)
	}
	if err := svc.ConfirmMFA(ctx, actor, totpCodeFor(t, enrollment.Secret, clock)); err != nil {
		t.Fatalf("ConfirmMFA: %v", err)
	}
	if _, err := svc.ValidateSession(ctx, login.RawSessionToken); err != nil {
		t.Fatalf("the session that confirmed the factor must stay signed in: %v", err)
	}
	if _, err := svc.ValidateSession(ctx, other.RawSessionToken); !errors.Is(err, adminentity.ErrUnauthorized) {
		t.Fatalf("a session opened before the factor must end once it is active, got %v", err)
	}
	if _, err := svc.EnrollMFA(ctx, actor, pw, ""); !errors.Is(err, adminentity.ErrInvalidMFACode) {
		t.Fatalf("replacing an active factor must require a code from it, got %v", err)
	}
	if _, err := svc.Authenticate(ctx, email, pw, "", ""); !errors.Is(err, adminentity.ErrMFARequired) {
		t.Fatalf("after confirmation the code is required, got %v", err)
	}
	if _, err := svc.Authenticate(ctx, email, pw, code(), ""); !errors.Is(err, adminentity.ErrMFACodeReused) {
		t.Fatalf("the code used to confirm must not sign in again, got %v", err)
	}
	clock = clock.Add(30 * time.Second)
	fresh := code()
	if _, err := svc.Authenticate(ctx, email, pw, fresh, ""); err != nil {
		t.Fatalf("a fresh code must sign in: %v", err)
	}
	if _, err := svc.Authenticate(ctx, email, pw, fresh, ""); !errors.Is(err, adminentity.ErrMFACodeReused) {
		t.Fatalf("a code must not be replayed within its window, got %v", err)
	}

	clock = clock.Add(30 * time.Second)
	if err := svc.DisableMFA(ctx, actor, "wrong-passphrase-0000", code()); !errors.Is(err, adminentity.ErrInvalidCredentials) {
		t.Fatalf("disabling must require the password, got %v", err)
	}
	if err := svc.DisableMFA(ctx, actor, pw, "000000"); !errors.Is(err, adminentity.ErrInvalidMFACode) {
		t.Fatalf("disabling must require a valid code, got %v", err)
	}
	if err := svc.DisableMFA(ctx, actor, pw, code()); err != nil {
		t.Fatalf("DisableMFA: %v", err)
	}
	if _, err := svc.Authenticate(ctx, email, pw, "", ""); err != nil {
		t.Fatalf("after disabling no code is required: %v", err)
	}
}

func totpCodeFor(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// secretOf decrypts the administrator's active TOTP secret straight from the repository.
func secretOf(t *testing.T, svc *Service, actor adminentity.SessionActor) string {
	t.Helper()
	adm, err := svc.repo.GetByID(context.Background(), actor.AdminID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := svc.cipher.Decrypt(totpSecretPurpose, []byte("admin:"+adm.ID.String()), adm.TOTPSecretEnc)
	if err != nil {
		t.Fatal(err)
	}
	return string(plain)
}
