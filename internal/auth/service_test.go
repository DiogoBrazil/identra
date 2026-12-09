package auth

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type memIdentityRepo struct {
	mu      sync.Mutex
	schemas map[uuid.UUID][]identity.SchemaVersion
	users   map[uuid.UUID]map[uuid.UUID]identity.User
	uniques map[uuid.UUID]map[uuid.UUID][]identity.UniqueAttributeEntry
	creds   map[uuid.UUID]map[uuid.UUID]string // realm -> user -> passwordHash
}

func newMemIdentityRepo() *memIdentityRepo {
	return &memIdentityRepo{
		schemas: make(map[uuid.UUID][]identity.SchemaVersion),
		users:   make(map[uuid.UUID]map[uuid.UUID]identity.User),
		uniques: make(map[uuid.UUID]map[uuid.UUID][]identity.UniqueAttributeEntry),
		creds:   make(map[uuid.UUID]map[uuid.UUID]string),
	}
}

func (m *memIdentityRepo) CreateSchemaDraft(_ context.Context, realmID uuid.UUID, def identity.SchemaDefinition, jsonSchema json.RawMessage, _ audit.Event) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sv := identity.SchemaVersion{
		ID:            uuid.New(),
		RealmID:       realmID,
		VersionNumber: len(m.schemas[realmID]) + 1,
		Status:        identity.SchemaStatusDraft,
		Definition:    def,
		JSONSchema:    jsonSchema,
	}
	m.schemas[realmID] = append(m.schemas[realmID], sv)
	return sv, nil
}

func (m *memIdentityRepo) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.Status == identity.SchemaStatusPublished {
			return sv, nil
		}
	}
	return identity.SchemaVersion{}, identity.ErrSchemaNotPublished
}

func (m *memIdentityRepo) GetSchemaVersion(_ context.Context, realmID uuid.UUID, versionNumber int) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.VersionNumber == versionNumber {
			return sv, nil
		}
	}
	return identity.SchemaVersion{}, identity.ErrSchemaNotFound
}

func (m *memIdentityRepo) CountUsers(_ context.Context, realmID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.users[realmID])), nil
}

func (m *memIdentityRepo) PublishSchema(_ context.Context, realmID uuid.UUID, versionNumber int, _ int, _ identity.UniqueReindexer, _ audit.Event) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.schemas[realmID] {
		if m.schemas[realmID][i].VersionNumber == versionNumber {
			m.schemas[realmID][i].Status = identity.SchemaStatusPublished
			return m.schemas[realmID][i], nil
		}
	}
	return identity.SchemaVersion{}, identity.ErrSchemaNotFound
}

func (m *memIdentityRepo) CreateUser(_ context.Context, realmID uuid.UUID, user identity.User, uniqueEntries []identity.UniqueAttributeEntry, passwordHash string, _ audit.Event) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[realmID] == nil {
		m.users[realmID] = make(map[uuid.UUID]identity.User)
		m.uniques[realmID] = make(map[uuid.UUID][]identity.UniqueAttributeEntry)
		m.creds[realmID] = make(map[uuid.UUID]string)
	}
	for _, entry := range uniqueEntries {
		for _, existing := range m.uniques[realmID] {
			for _, ex := range existing {
				if ex.AttributeID == entry.AttributeID && ex.NormalizedValue == entry.NormalizedValue {
					return identity.User{}, identity.ErrDuplicateAttribute
				}
			}
		}
	}
	user.Attributes = maps.Clone(user.Attributes)
	m.users[realmID][user.ID] = user
	m.uniques[realmID][user.ID] = slices.Clone(uniqueEntries)
	if passwordHash != "" {
		m.creds[realmID][user.ID] = passwordHash
	}
	return user, nil
}

func (m *memIdentityRepo) GetUserByID(_ context.Context, realmID, userID uuid.UUID) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identity.User{}, identity.ErrUserNotFound
	}
	u.Attributes = maps.Clone(u.Attributes)
	return u, nil
}

func (m *memIdentityRepo) ListUsers(_ context.Context, realmID uuid.UUID, _, _ int) ([]identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]identity.User, 0, len(m.users[realmID]))
	for _, u := range m.users[realmID] {
		out = append(out, u)
	}
	return out, nil
}

func (m *memIdentityRepo) UpdateUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []identity.UniqueAttributeEntry, _ audit.Event) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identity.User{}, identity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identity.User{}, identity.ErrUserConflict
	}
	u.Attributes = maps.Clone(attrs)
	u.SchemaVersion = schemaVersion
	u.Version++
	m.users[realmID][userID] = u
	m.uniques[realmID][userID] = slices.Clone(uniqueEntries)
	return u, nil
}

func (m *memIdentityRepo) DisableUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, _ audit.Event) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[realmID][userID]
	u.Enabled = false
	u.Version++
	m.users[realmID][userID] = u
	return u, nil
}

func (m *memIdentityRepo) DeleteUser(context.Context, uuid.UUID, uuid.UUID, int, audit.Event) error {
	return nil
}

func (m *memIdentityRepo) FindByLoginIdentifier(_ context.Context, realmID uuid.UUID, _ int, candidateValues []identity.LoginCandidate) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for uid, entries := range m.uniques[realmID] {
		for _, e := range entries {
			if e.IsLoginIdentifier && slices.Contains(candidateValues, identity.LoginCandidate{AttributeID: e.AttributeID, Value: e.NormalizedValue}) {
				u := m.users[realmID][uid]
				u.Attributes = maps.Clone(u.Attributes)
				return u, nil
			}
		}
	}
	return identity.User{}, identity.ErrUserNotFound
}

type memAuthRepo struct {
	mu       sync.Mutex
	idRepo   *memIdentityRepo
	sessions map[uuid.UUID]map[uuid.UUID]Session
}

func newMemAuthRepo(idRepo *memIdentityRepo) *memAuthRepo {
	return &memAuthRepo{
		idRepo:   idRepo,
		sessions: make(map[uuid.UUID]map[uuid.UUID]Session),
	}
}

func (m *memAuthRepo) GetPasswordCredential(_ context.Context, realmID, userID uuid.UUID) (string, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	h, ok := m.idRepo.creds[realmID][userID]
	if !ok {
		return "", ErrInvalidCredentials
	}
	return h, nil
}

func (m *memAuthRepo) UpdatePasswordCredential(_ context.Context, realmID, userID uuid.UUID, newHash string) error {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	if m.idRepo.creds[realmID] == nil {
		m.idRepo.creds[realmID] = make(map[uuid.UUID]string)
	}
	m.idRepo.creds[realmID][userID] = newHash
	return nil
}

func (m *memAuthRepo) CreateSession(_ context.Context, realmID uuid.UUID, session Session, verifiedHash, rehash string, _ audit.Event) error {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if verifiedHash != "" && m.idRepo.creds[realmID][session.UserID] != verifiedHash {
		return ErrInvalidCredentials
	}
	if rehash != "" {
		m.idRepo.creds[realmID][session.UserID] = rehash
	}
	if m.sessions[realmID] == nil {
		m.sessions[realmID] = make(map[uuid.UUID]Session)
	}
	m.sessions[realmID][session.ID] = session
	return nil
}

func (m *memAuthRepo) GetSessionByTokenHash(_ context.Context, realmID uuid.UUID, tokenHash []byte) (Session, identity.User, error) {
	m.mu.Lock()
	var found *Session
	for _, s := range m.sessions[realmID] {
		if slices.Equal(s.SessionTokenHash, tokenHash) {
			cp := s
			found = &cp
			break
		}
	}
	m.mu.Unlock()
	if found == nil {
		return Session{}, identity.User{}, ErrSessionInvalid
	}
	u, err := m.idRepo.GetUserByID(context.Background(), realmID, found.UserID)
	if err != nil {
		return Session{}, identity.User{}, ErrSessionInvalid
	}
	return *found, u, nil
}

func (m *memAuthRepo) TouchSession(_ context.Context, realmID, sessionID uuid.UUID, newIdleExpiry time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[realmID][sessionID]; ok {
		s.IdleExpiresAt = newIdleExpiry
		m.sessions[realmID][sessionID] = s
	}
	return nil
}

func (m *memAuthRepo) ListUserSessions(_ context.Context, realmID, userID uuid.UUID) ([]Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Session
	for _, s := range m.sessions[realmID] {
		if s.UserID == userID && s.RevokedAt == nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *memAuthRepo) RevokeSession(_ context.Context, realmID, sessionID, userID uuid.UUID, _ audit.Event) ([]LogoutTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[realmID][sessionID]
	if !ok || s.UserID != userID || s.RevokedAt != nil {
		return nil, ErrSessionInvalid
	}
	now := time.Now().UTC()
	s.RevokedAt = &now
	m.sessions[realmID][sessionID] = s
	return nil, nil
}

func (m *memAuthRepo) ChangePassword(_ context.Context, realmID, userID, keepSessionID uuid.UUID, verifiedHash, newHash string, _ audit.Event) ([]LogoutTarget, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.idRepo.creds[realmID][userID] != verifiedHash {
		return nil, ErrInvalidCredentials
	}
	m.idRepo.creds[realmID][userID] = newHash
	now := time.Now().UTC()
	for id, s := range m.sessions[realmID] {
		if s.UserID == userID && id != keepSessionID && s.RevokedAt == nil {
			s.RevokedAt = &now
			m.sessions[realmID][id] = s
		}
	}
	return nil, nil
}

func (m *memAuthRepo) RevokeAllUserSessions(_ context.Context, realmID, userID uuid.UUID, _ audit.Event) ([]LogoutTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for id, s := range m.sessions[realmID] {
		if s.UserID == userID && s.RevokedAt == nil {
			s.RevokedAt = &now
			m.sessions[realmID][id] = s
		}
	}
	return nil, nil
}

type noopAudit struct{}

func (noopAudit) Record(context.Context, audit.Event) error                  { return nil }
func (noopAudit) RecordTx(context.Context, database.DBTX, audit.Event) error { return nil }
func (noopAudit) List(context.Context, audit.ListFilter) ([]audit.Event, error) {
	return nil, nil
}

func setupAuthTestService(t *testing.T, selfReg bool) (*Service, *identity.Service, *memAuthRepo, *memIdentityRepo, realm.Realm) {
	t.Helper()
	ctx := context.Background()
	idRepo := newMemIdentityRepo()
	authRepo := newMemAuthRepo(idRepo)
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	auditSvc := audit.NewService(noopAudit{})
	idSvc := identity.NewService(idRepo, hasher, masterKey)
	rl := NewMultiDimRateLimiter(
		RateLimitRule{MaxAttempts: 50, Window: time.Minute},
		RateLimitRule{MaxAttempts: 20, Window: time.Minute},
		RateLimitRule{MaxAttempts: 5, Window: time.Minute},
	)
	authSvc := NewService(authRepo, idSvc, hasher, auditSvc, rl)

	settings := realm.DefaultSettings()
	settings.SelfRegistrationEnabled = selfReg
	testRealm := realm.Realm{
		ID:          uuid.New(),
		Slug:        "acme",
		DisplayName: "Acme Corp",
		Status:      realm.StatusActive,
		Settings:    settings,
	}

	draft, err := idSvc.CreateSchemaDraft(ctx, testRealm.ID, nil, identity.SchemaDefinition{
		Attributes: []identity.AttributeDefinition{
			{Name: "name", Label: "Nome", Type: identity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
			{Name: "email", Label: "E-mail", Type: identity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: false, VisibleToUser: true},
		},
	})
	if err != nil {
		t.Fatalf("CreateSchemaDraft: %v", err)
	}
	if _, _, err := idSvc.PublishSchema(ctx, testRealm.ID, nil, draft.VersionNumber); err != nil {
		t.Fatalf("PublishSchema: %v", err)
	}

	return authSvc, idSvc, authRepo, idRepo, testRealm
}

func TestAuthenticateSelfRegRehashAndChangePassword(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, idRepo, rl := setupAuthTestService(t, false)

	// 1. Self-registration rejected when disabled
	if _, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "A", "email": "a@example.com"}, "10.0.0.1", ""); !errors.Is(err, ErrRegistrationDisabled) {
		t.Fatalf("expected ErrRegistrationDisabled, got %v", err)
	}

	// Without e-mail delivery, enabling self-registration is still not enough.
	rl.Settings.SelfRegistrationEnabled = true
	if _, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "A", "email": "a@example.com"}, "10.0.0.1", ""); !errors.Is(err, ErrRegistrationDisabled) {
		t.Fatalf("expected ErrRegistrationDisabled without verification e-mail, got %v", err)
	}
	regRes := seedUserSession(t, authSvc, rl, map[string]any{"name": "Alice", "email": "alice@example.com"}, "alice-strong-password-15")

	// 2. Anti-enumeration: non-existent user vs wrong password return identical ErrInvalidCredentials
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "nobody@example.com", "any-password-here", "10.0.0.2", "ua"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for unknown user, got %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "wrong-password-15", "10.0.0.2", "ua"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}

	// 3. Second login creates another session, and ChangePassword revokes the first session
	loginRes, err := authSvc.AuthenticatePassword(ctx, rl, "ALICE@example.com", "alice-strong-password-15", "10.0.0.3", "ua-2")
	if err != nil {
		t.Fatalf("AuthenticatePassword: %v", err)
	}
	if err := authSvc.ChangePassword(ctx, rl, loginRes.Session, "alice-strong-password-15", "new-stronger-password-15"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, regRes.RawSessionToken); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected older session invalidated after password change, got %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, loginRes.RawSessionToken); err != nil {
		t.Fatalf("expected current session to remain valid, got %v", err)
	}

	// 4. Transparent rehash when cost parameters increase
	authSvc.hasher = crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 16384, Time: 2, Threads: 1, KeyLen: 32}, 2)
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "new-stronger-password-15", "10.0.0.4", "ua-3"); err != nil {
		t.Fatalf("AuthenticatePassword rehash: %v", err)
	}
	newStored := idRepo.creds[rl.ID][regRes.User.ID]
	if authSvc.hasher.NeedsRehash(newStored) {
		t.Fatalf("expected transparent rehash on login, hash still old: %s", newStored)
	}

	// 5. Disabled user cannot authenticate
	_, _ = idSvc.DisableUser(ctx, rl.ID, nil, regRes.User.ID, regRes.User.Version)
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "new-stronger-password-15", "10.0.0.5", "ua-4"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected disabled user login to return ErrInvalidCredentials, got %v", err)
	}
}

func TestRequiredMFARealmRejectsPasswordOnlySessions(t *testing.T) {
	ctx := context.Background()
	authSvc, _, repo, _, rl := setupAuthTestService(t, false)
	rl.Settings.SelfRegistrationEnabled = true
	attrs := map[string]any{"name": "Test User", "email": "mfa-check@example.test"}
	const password = "synthetic-password-for-test"
	previous := seedUserSession(t, authSvc, rl, attrs, password)
	rl.Settings.MFAPolicy = "required"
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "mfa-check@example.test", password, "192.0.2.2", "test"); !errors.Is(err, ErrMFARequired) {
		t.Errorf("MFA-required realm accepted a password-only login: %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, previous.RawSessionToken); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("MFA-required realm accepted a legacy password-only session: %v", err)
	}
	if count := len(repo.sessions[rl.ID]); count != 1 {
		t.Fatalf("MFA-required flows created unexpected sessions: %d", count)
	}
}

func (m *memIdentityRepo) SetEmailVerified(_ context.Context, realmID, userID uuid.UUID, verified bool, _ audit.Event) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identity.User{}, identity.ErrUserNotFound
	}
	u.EmailVerifiedAt = nil
	if verified {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}
	m.users[realmID][userID] = u
	return u, nil
}

// seedUserSession creates a user with a password and a verified e-mail and opens an SSO session,
// standing in for the former password-based self-registration in tests that need a signed-in user.
func seedUserSession(t *testing.T, authSvc *Service, rl realm.Realm, attrs map[string]any, password string) AuthResult {
	t.Helper()
	ctx := context.Background()
	user, err := authSvc.identitySvc.CreateUserWithOptions(ctx, rl.ID, "test", nil, attrs, password, identity.CreateUserOptions{EmailVerified: true})
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	res, err := authSvc.issueSessionWithAMR(ctx, rl, user, "ua", "", "", []string{"pwd"}, "1")
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return res
}
