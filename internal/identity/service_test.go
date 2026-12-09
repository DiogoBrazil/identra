package identity

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
)

// memoryIdentityRepo simulates PostgreSQL UNIQUE(realm_id, attribute_id, normalized_value)
// and optimistic concurrency under concurrent goroutines.
type memoryIdentityRepo struct {
	mu      sync.Mutex
	schemas map[uuid.UUID][]SchemaVersion
	users   map[uuid.UUID]map[uuid.UUID]User
	uniques map[uuid.UUID]map[uuid.UUID][]UniqueAttributeEntry // realm -> user -> entries
}

func newMemoryIdentityRepo() *memoryIdentityRepo {
	return &memoryIdentityRepo{
		schemas: make(map[uuid.UUID][]SchemaVersion),
		users:   make(map[uuid.UUID]map[uuid.UUID]User),
		uniques: make(map[uuid.UUID]map[uuid.UUID][]UniqueAttributeEntry),
	}
}

func (m *memoryIdentityRepo) CreateSchemaDraft(_ context.Context, realmID uuid.UUID, def SchemaDefinition, jsonSchema json.RawMessage, _ audit.Event) (SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := len(m.schemas[realmID]) + 1
	sv := SchemaVersion{
		ID:            uuid.New(),
		RealmID:       realmID,
		VersionNumber: next,
		Status:        SchemaStatusDraft,
		Definition:    def,
		JSONSchema:    jsonSchema,
		CreatedAt:     time.Now().UTC(),
	}
	m.schemas[realmID] = append(m.schemas[realmID], sv)
	return sv, nil
}

func (m *memoryIdentityRepo) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.Status == SchemaStatusPublished {
			return sv, nil
		}
	}
	return SchemaVersion{}, ErrSchemaNotPublished
}

func (m *memoryIdentityRepo) GetSchemaVersion(_ context.Context, realmID uuid.UUID, versionNumber int) (SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.VersionNumber == versionNumber {
			return sv, nil
		}
	}
	return SchemaVersion{}, ErrSchemaNotFound
}

func (m *memoryIdentityRepo) CountUsers(_ context.Context, realmID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.users[realmID])), nil
}

func (m *memoryIdentityRepo) PublishSchema(_ context.Context, realmID uuid.UUID, versionNumber int, _ int, reindex UniqueReindexer, _ audit.Event) (SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.schemas[realmID]
	targetIdx := -1
	for i := range list {
		if list[i].VersionNumber == versionNumber {
			targetIdx = i
		}
	}
	if targetIdx < 0 {
		return SchemaVersion{}, ErrSchemaNotFound
	}
	if list[targetIdx].Status != SchemaStatusDraft {
		return SchemaVersion{}, ErrSchemaVersionConflict
	}
	for i := range list {
		if list[i].Status == SchemaStatusPublished {
			list[i].Status = SchemaStatusArchived
		}
	}
	now := time.Now().UTC()
	list[targetIdx].Status = SchemaStatusPublished
	list[targetIdx].PublishedAt = &now

	if reindex != nil {
		nextUniques := make(map[uuid.UUID][]UniqueAttributeEntry)
		for uid, u := range m.users[realmID] {
			entries, err := reindex(u)
			if err != nil {
				return SchemaVersion{}, err
			}
			for _, e := range entries {
				for _, otherEntries := range nextUniques {
					for _, oe := range otherEntries {
						if oe.AttributeID == e.AttributeID && oe.NormalizedValue == e.NormalizedValue {
							return SchemaVersion{}, ErrDuplicateAttribute
						}
					}
				}
			}
			nextUniques[uid] = entries
		}
		m.uniques[realmID] = nextUniques
	}

	return list[targetIdx], nil
}

func (m *memoryIdentityRepo) CreateUser(_ context.Context, realmID uuid.UUID, user User, uniqueEntries []UniqueAttributeEntry, _ string, _ audit.Event) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[realmID] == nil {
		m.users[realmID] = make(map[uuid.UUID]User)
	}
	if m.uniques[realmID] == nil {
		m.uniques[realmID] = make(map[uuid.UUID][]UniqueAttributeEntry)
	}
	for _, entry := range uniqueEntries {
		for _, existing := range m.uniques[realmID] {
			for _, ex := range existing {
				if ex.AttributeID == entry.AttributeID && ex.NormalizedValue == entry.NormalizedValue {
					return User{}, ErrDuplicateAttribute
				}
			}
		}
	}
	now := time.Now().UTC()
	user.CreatedAt = now
	user.UpdatedAt = now
	user.Attributes = maps.Clone(user.Attributes)
	m.users[realmID][user.ID] = user
	m.uniques[realmID][user.ID] = slices.Clone(uniqueEntries)
	return user, nil
}

func (m *memoryIdentityRepo) GetUserByID(_ context.Context, realmID, userID uuid.UUID) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return User{}, ErrUserNotFound
	}
	u.Attributes = maps.Clone(u.Attributes)
	return u, nil
}

func (m *memoryIdentityRepo) ListUsers(_ context.Context, realmID uuid.UUID, _, _ int) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]User, 0, len(m.users[realmID]))
	for _, u := range m.users[realmID] {
		u.Attributes = maps.Clone(u.Attributes)
		out = append(out, u)
	}
	return out, nil
}

func (m *memoryIdentityRepo) UpdateUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []UniqueAttributeEntry, _ audit.Event) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return User{}, ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return User{}, ErrUserConflict
	}
	for _, entry := range uniqueEntries {
		for uid, existing := range m.uniques[realmID] {
			if uid == userID {
				continue
			}
			for _, ex := range existing {
				if ex.AttributeID == entry.AttributeID && ex.NormalizedValue == entry.NormalizedValue {
					return User{}, ErrDuplicateAttribute
				}
			}
		}
	}
	u.Attributes = maps.Clone(attrs)
	u.SchemaVersion = schemaVersion
	u.Version++
	u.UpdatedAt = time.Now().UTC()
	m.users[realmID][userID] = u
	m.uniques[realmID][userID] = slices.Clone(uniqueEntries)
	return u, nil
}

func (m *memoryIdentityRepo) DisableUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, _ audit.Event) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return User{}, ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return User{}, ErrUserConflict
	}
	u.Enabled = false
	u.Version++
	m.users[realmID][userID] = u
	return u, nil
}

func (m *memoryIdentityRepo) DeleteUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return ErrUserConflict
	}
	delete(m.users[realmID], userID)
	delete(m.uniques[realmID], userID)
	return nil
}

func (m *memoryIdentityRepo) FindByLoginIdentifier(_ context.Context, realmID uuid.UUID, _ int, candidateValues []LoginCandidate) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for uid, entries := range m.uniques[realmID] {
		for _, e := range entries {
			if e.IsLoginIdentifier && slices.Contains(candidateValues, LoginCandidate{AttributeID: e.AttributeID, Value: e.NormalizedValue}) {
				u := m.users[realmID][uid]
				u.Attributes = maps.Clone(u.Attributes)
				return u, nil
			}
		}
	}
	return User{}, ErrUserNotFound
}

func TestMultiRealmDynamicSchemasConcurrencyAndSensitiveLookup(t *testing.T) {
	ctx := context.Background()
	repo := newMemoryIdentityRepo()
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 4)
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(repo, hasher, masterKey)

	realmA := uuid.New()
	realmB := uuid.New()
	adminID := uuid.New()

	// Realm A: email + name
	draftA, err := svc.CreateSchemaDraft(ctx, realmA, &adminID, SchemaDefinition{
		Attributes: []AttributeDefinition{
			{Name: "name", Label: "Nome", Type: TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
			{Name: "email", Label: "E-mail", Type: TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: false, VisibleToUser: true},
		},
	})
	if err != nil {
		t.Fatalf("draftA: %v", err)
	}
	if _, _, err := svc.PublishSchema(ctx, realmA, &adminID, draftA.VersionNumber); err != nil {
		t.Fatalf("publishA: %v", err)
	}

	// Realm B: name + sensitive CPF (login identifier) + registration + access_level
	draftB, err := svc.CreateSchemaDraft(ctx, realmB, &adminID, SchemaDefinition{
		Attributes: []AttributeDefinition{
			{Name: "name", Label: "Nome", Type: TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
			{Name: "cpf", Label: "CPF", Type: TypeCPF, Required: true, Unique: true, LoginIdentifier: true, Sensitive: true, EditableByUser: false, VisibleToUser: true},
			{Name: "registration", Label: "Matrícula", Type: TypeString, Required: true, Unique: true, EditableByUser: false, VisibleToUser: true},
			{Name: "access_level", Label: "Nível", Type: TypeInteger, Required: true, EditableByUser: false, VisibleToUser: true},
		},
	})
	if err != nil {
		t.Fatalf("draftB: %v", err)
	}
	if _, _, err := svc.PublishSchema(ctx, realmB, &adminID, draftB.VersionNumber); err != nil {
		t.Fatalf("publishB: %v", err)
	}

	// 1. Concurrent creation of same unique email in Realm A: 1 wins, 9 get ErrDuplicateAttribute
	var wins atomic.Int32
	var dupes atomic.Int32
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := svc.CreateUser(ctx, realmA, "administrator", &adminID, map[string]any{
				"name":  "João",
				"email": "JOAO@Example.com",
			}, "")
			if err == nil {
				wins.Add(1)
			} else if errors.Is(err, ErrDuplicateAttribute) {
				dupes.Add(1)
			} else {
				t.Errorf("goroutine %d unexpected error: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || dupes.Load() != 9 {
		t.Fatalf("expected 1 win and 9 duplicates, got wins=%d dupes=%d", wins.Load(), dupes.Load())
	}

	// 2. Same name in Realm B with sensitive CPF + leading-zero registration
	uB, err := svc.CreateUser(ctx, realmB, "administrator", &adminID, map[string]any{
		"name":         "Maria Silva",
		"cpf":          "000.000.001-91",
		"registration": "001234",
		"access_level": 3,
	}, "strong-user-password-15-chars")
	if err != nil {
		t.Fatalf("create user in realm B: %v", err)
	}

	// Verify sensitive CPF index stored with hmac: prefix (not plaintext)
	entries := repo.uniques[realmB][uB.ID]
	hasHMAC := false
	for _, e := range entries {
		if strings.HasPrefix(e.NormalizedValue, "hmac:") && !strings.Contains(e.NormalizedValue, "00000000191") {
			hasHMAC = true
		}
	}
	if !hasHMAC {
		t.Fatalf("expected sensitive CPF stored as hmac:<hex>, got %+v", entries)
	}

	// Lookup by unformatted CPF succeeds in Realm B and fails in Realm A
	foundB, err := svc.LookupByLoginIdentifier(ctx, realmB, "00000000191")
	if err != nil || foundB.ID != uB.ID {
		t.Fatalf("expected LookupByLoginIdentifier to resolve Maria in Realm B, got id=%v err=%v", foundB.ID, err)
	}
	if _, err := svc.LookupByLoginIdentifier(ctx, realmA, "00000000191"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound in Realm A for Realm B's CPF, got %v", err)
	}

	// 3. Self-edit blocked on editable_by_user=false
	if _, err := svc.UpdateUserProfile(ctx, realmB, "user", &uB.ID, uB.ID, uB.Version, map[string]any{
		"access_level": 99,
	}, true); !errors.Is(err, ErrAttributeNotEditable) {
		t.Fatalf("expected ErrAttributeNotEditable on self-edit of protected field, got %v", err)
	}

	// Self-edit allowed on editable_by_user=true
	updatedB, err := svc.UpdateUserProfile(ctx, realmB, "user", &uB.ID, uB.ID, uB.Version, map[string]any{
		"name": "Maria S.",
	}, true)
	if err != nil || updatedB.Attributes["name"] != "Maria S." {
		t.Fatalf("expected self-edit of name to succeed, got %+v err=%v", updatedB, err)
	}

	// ListUsers with maskSensitive=true masks CPF
	listed, err := svc.ListUsers(ctx, realmB, 25, 0, true)
	if err != nil || len(listed) != 1 || listed[0].Attributes["cpf"] != "[SENSITIVE]" {
		t.Fatalf("expected cpf masked in ListUsers, got %+v err=%v", listed, err)
	}
}

func (m *memoryIdentityRepo) SetEmailVerified(_ context.Context, realmID, userID uuid.UUID, verified bool, _ audit.Event) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return User{}, ErrUserNotFound
	}
	u.EmailVerifiedAt = nil
	if verified {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}
	m.users[realmID][userID] = u
	return u, nil
}
