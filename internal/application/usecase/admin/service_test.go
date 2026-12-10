package admin

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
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
	limiter := ratelimit.NewMultiDimRateLimiter(ratelimit.RateLimitRule{}, ratelimit.RateLimitRule{}, ratelimit.RateLimitRule{MaxAttempts: 3, Window: 5 * time.Minute})
	svc := NewService(repo, hasher, nil, nil, nil, auditusecase.NewService(&fakes.AuditRepository{}), limiter)
	if _, err := svc.BootstrapGlobalAdmin(ctx, "root@example.com", "very-strong-admin-passphrase-123"); err != nil {
		t.Fatal(err)
	}

	for i, email := range []string{"root@example.com", "ROOT@example.com", " Root@Example.com "} {
		if _, err := svc.Authenticate(ctx, email, "wrong-passphrase-0000", "", "203.0.113.4"); !errors.Is(err, adminentity.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, err := svc.Authenticate(ctx, "root@example.com", "very-strong-admin-passphrase-123", "", "198.51.100.1"); !errors.Is(err, adminentity.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited once the account budget is spent (case variants count together), got %v", err)
	}
}
