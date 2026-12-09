package admin

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type memoryAdminRepo struct {
	mu          sync.Mutex
	admins      map[uuid.UUID]Administrator
	byEmail     map[string]uuid.UUID
	memberships map[uuid.UUID][]uuid.UUID
	sessions    map[string]AdminSession
}

func newMemoryAdminRepo() *memoryAdminRepo {
	return &memoryAdminRepo{
		admins:      make(map[uuid.UUID]Administrator),
		byEmail:     make(map[string]uuid.UUID),
		memberships: make(map[uuid.UUID][]uuid.UUID),
		sessions:    make(map[string]AdminSession),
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

func (m *memoryAdminRepo) CreateAdmin(_ context.Context, adm Administrator, _ audit.Event) (Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.insertAdmin(adm)
}

func (m *memoryAdminRepo) CreateInitialGlobalAdmin(_ context.Context, adm Administrator, _ audit.Event) (Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.admins {
		if a.IsGlobalAdmin {
			return Administrator{}, ErrBootstrapAlreadyDone
		}
	}
	return m.insertAdmin(adm)
}

func (m *memoryAdminRepo) insertAdmin(adm Administrator) (Administrator, error) {
	if _, ok := m.byEmail[adm.Email]; ok {
		return Administrator{}, ErrAdminAlreadyExists
	}
	now := time.Now().UTC()
	adm.CreatedAt = now
	adm.UpdatedAt = now
	m.admins[adm.ID] = adm
	m.byEmail[adm.Email] = adm.ID
	return adm, nil
}

func (m *memoryAdminRepo) GetByEmail(_ context.Context, email string) (Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byEmail[email]
	if !ok {
		return Administrator{}, ErrAdminNotFound
	}
	return m.admins[id], nil
}

func (m *memoryAdminRepo) GetByID(_ context.Context, id uuid.UUID) (Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	adm, ok := m.admins[id]
	if !ok {
		return Administrator{}, ErrAdminNotFound
	}
	return adm, nil
}

func (m *memoryAdminRepo) ListRealmMemberships(_ context.Context, adminID uuid.UUID) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]uuid.UUID(nil), m.memberships[adminID]...), nil
}

func (m *memoryAdminRepo) AssignRealmAdmin(_ context.Context, adminID, realmID uuid.UUID, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.memberships[adminID] = append(m.memberships[adminID], realmID)
	return nil
}

func (m *memoryAdminRepo) DisableOrDemoteAdmin(_ context.Context, targetID uuid.UUID, disable, demoteGlobal bool, _ audit.Event) (Administrator, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.admins[targetID]
	if !ok {
		return Administrator{}, ErrAdminNotFound
	}
	if target.IsGlobalAdmin && target.Enabled && (disable || demoteGlobal) {
		count := 0
		for _, a := range m.admins {
			if a.IsGlobalAdmin && a.Enabled {
				count++
			}
		}
		if count <= 1 {
			return Administrator{}, ErrLastGlobalAdmin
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

func (m *memoryAdminRepo) CreateSession(_ context.Context, session AdminSession, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[string(session.TokenHash)] = session
	return nil
}

func (m *memoryAdminRepo) GetSessionByTokenHash(_ context.Context, tokenHash []byte) (AdminSession, Administrator, []uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[string(tokenHash)]
	if !ok {
		return AdminSession{}, Administrator{}, nil, ErrSessionNotFound
	}
	adm := m.admins[sess.AdministratorID]
	return sess, adm, append([]uuid.UUID(nil), m.memberships[adm.ID]...), nil
}

func (m *memoryAdminRepo) TouchSession(context.Context, uuid.UUID, time.Time) error { return nil }

func (m *memoryAdminRepo) RevokeSession(_ context.Context, sessionID uuid.UUID, _ audit.Event) error {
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

type noopAuditRepo struct{}

func (noopAuditRepo) Record(context.Context, audit.Event) error                  { return nil }
func (noopAuditRepo) RecordTx(context.Context, database.DBTX, audit.Event) error { return nil }
func (noopAuditRepo) List(context.Context, audit.ListFilter) ([]audit.Event, error) {
	return nil, nil
}

type memoryRealmRepo struct {
	mu           sync.Mutex
	realms       map[uuid.UUID]realm.Realm
	bySlug       map[string]uuid.UUID
	usersCount   map[uuid.UUID]int
	clientsCount map[uuid.UUID]int
}

func newMemoryRealmRepo() *memoryRealmRepo {
	return &memoryRealmRepo{
		realms:       make(map[uuid.UUID]realm.Realm),
		bySlug:       make(map[string]uuid.UUID),
		usersCount:   make(map[uuid.UUID]int),
		clientsCount: make(map[uuid.UUID]int),
	}
}

func (r *memoryRealmRepo) CreateWithKey(_ context.Context, rl realm.Realm, _ crypto.GeneratedSigningKey, _ audit.Event) (realm.Realm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.bySlug[rl.Slug]; exists {
		return realm.Realm{}, realm.ErrRealmConflict
	}
	now := time.Now().UTC()
	rl.CreatedAt = now
	rl.UpdatedAt = now
	r.realms[rl.ID] = rl
	r.bySlug[rl.Slug] = rl.ID
	return rl, nil
}

func (r *memoryRealmRepo) GetByID(_ context.Context, id uuid.UUID) (realm.Realm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rl, ok := r.realms[id]
	if !ok {
		return realm.Realm{}, realm.ErrRealmNotFound
	}
	return rl, nil
}

func (r *memoryRealmRepo) GetBySlug(_ context.Context, slug string) (realm.Realm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.bySlug[slug]
	if !ok {
		return realm.Realm{}, realm.ErrRealmNotFound
	}
	return r.realms[id], nil
}

func (r *memoryRealmRepo) List(_ context.Context, _, _ int) ([]realm.Realm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]realm.Realm, 0, len(r.realms))
	for _, rl := range r.realms {
		out = append(out, rl)
	}
	return out, nil
}

func (r *memoryRealmRepo) ListByIDs(_ context.Context, ids []uuid.UUID, _, _ int) ([]realm.Realm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]realm.Realm, 0, len(ids))
	for _, id := range ids {
		if rl, ok := r.realms[id]; ok {
			out = append(out, rl)
		}
	}
	return out, nil
}

func (r *memoryRealmRepo) Update(_ context.Context, p realm.UpdateParams, _ audit.Event) (realm.Realm, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rl, ok := r.realms[p.ID]
	if !ok {
		return realm.Realm{}, realm.ErrRealmNotFound
	}
	if rl.Version != p.ExpectedVersion {
		return realm.Realm{}, realm.ErrRealmConflict
	}
	if p.DisplayName != nil {
		rl.DisplayName = *p.DisplayName
	}
	if p.Status != nil {
		rl.Status = *p.Status
	}
	if p.Settings != nil {
		rl.Settings = *p.Settings
	}
	if p.Theme != nil {
		rl.Theme = *p.Theme
	}
	rl.Version++
	rl.UpdatedAt = time.Now().UTC()
	r.realms[rl.ID] = rl
	return rl, nil
}

func (r *memoryRealmRepo) Disable(ctx context.Context, id uuid.UUID, expectedVersion int, ev audit.Event) (realm.Realm, error) {
	disabled := realm.StatusDisabled
	return r.Update(ctx, realm.UpdateParams{ID: id, ExpectedVersion: expectedVersion, Status: &disabled}, ev)
}

func (r *memoryRealmRepo) Delete(_ context.Context, id uuid.UUID, expectedVersion int, _ audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rl, ok := r.realms[id]
	if !ok {
		return realm.ErrRealmNotFound
	}
	if rl.Version != expectedVersion {
		return realm.ErrRealmConflict
	}
	if rl.Status != realm.StatusDisabled {
		return realm.ErrRealmMustBeDisabled
	}
	uc := r.usersCount[id]
	cc := r.clientsCount[id]
	if uc > 0 || cc > 0 {
		return &realm.DependencyError{UsersCount: uc, ClientsCount: cc}
	}
	delete(r.bySlug, rl.Slug)
	delete(r.realms, id)
	return nil
}

func TestBootstrapAndLastGlobalAdminProtection(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryAdminRepo()
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := crypto.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	svc := NewService(repo, hasher, cipher, audit.NewService(noopAuditRepo{}))

	if _, err := svc.BootstrapGlobalAdmin(ctx, "root@example.com", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword for short password, got %v", err)
	}

	root, err := svc.BootstrapGlobalAdmin(ctx, "Root@Example.com", "very-strong-admin-passphrase-123")
	if err != nil {
		t.Fatalf("BootstrapGlobalAdmin: %v", err)
	}
	if root.Email != "root@example.com" || !root.IsGlobalAdmin {
		t.Fatalf("unexpected bootstrapped admin: %+v", root)
	}

	if _, err := svc.BootstrapGlobalAdmin(ctx, "second@example.com", "another-strong-passphrase-123"); !errors.Is(err, ErrBootstrapAlreadyDone) {
		t.Fatalf("expected ErrBootstrapAlreadyDone on second bootstrap, got %v", err)
	}

	actor := SessionActor{AdminID: root.ID, IsGlobalAdmin: true}
	if _, err := svc.DisableOrDemoteAdmin(ctx, actor, root.ID, true, false); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("expected ErrLastGlobalAdmin when disabling last global admin, got %v", err)
	}
}
