package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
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

type memIdentityRepo struct {
	mu      sync.Mutex
	schemas map[uuid.UUID][]identityentity.SchemaVersion
	users   map[uuid.UUID]map[uuid.UUID]identityentity.User
	uniques map[uuid.UUID]map[uuid.UUID][]identityentity.UniqueAttributeEntry
	creds   map[uuid.UUID]map[uuid.UUID]string // realm -> user -> passwordHash
}

func newMemIdentityRepo() *memIdentityRepo {
	return &memIdentityRepo{
		schemas: make(map[uuid.UUID][]identityentity.SchemaVersion),
		users:   make(map[uuid.UUID]map[uuid.UUID]identityentity.User),
		uniques: make(map[uuid.UUID]map[uuid.UUID][]identityentity.UniqueAttributeEntry),
		creds:   make(map[uuid.UUID]map[uuid.UUID]string),
	}
}

func (m *memIdentityRepo) CreateSchemaDraft(_ context.Context, realmID uuid.UUID, def identityentity.SchemaDefinition, jsonSchema json.RawMessage) (identityentity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sv := identityentity.SchemaVersion{
		ID:            uuid.NewV7(),
		RealmID:       realmID,
		VersionNumber: len(m.schemas[realmID]) + 1,
		Status:        identityentity.SchemaStatusDraft,
		Definition:    def,
		JSONSchema:    jsonSchema,
	}
	m.schemas[realmID] = append(m.schemas[realmID], sv)
	return sv, nil
}

func (m *memIdentityRepo) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (identityentity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.Status == identityentity.SchemaStatusPublished {
			return sv, nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotPublished
}

func (m *memIdentityRepo) GetSchemaVersion(_ context.Context, realmID uuid.UUID, versionNumber int) (identityentity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.VersionNumber == versionNumber {
			return sv, nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotFound
}

func (m *memIdentityRepo) CountUsers(_ context.Context, realmID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.users[realmID])), nil
}

func (m *memIdentityRepo) PublishSchema(_ context.Context, realmID uuid.UUID, versionNumber int, _ int, _ outbound.UniqueReindexer) (identityentity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.schemas[realmID] {
		if m.schemas[realmID][i].VersionNumber == versionNumber {
			for j := range m.schemas[realmID] {
				if m.schemas[realmID][j].Status == identityentity.SchemaStatusPublished {
					m.schemas[realmID][j].Status = identityentity.SchemaStatusArchived
				}
			}
			m.schemas[realmID][i].Status = identityentity.SchemaStatusPublished
			return m.schemas[realmID][i], nil
		}
	}
	return identityentity.SchemaVersion{}, identityentity.ErrSchemaNotFound
}

func (m *memIdentityRepo) CreateUser(_ context.Context, realmID uuid.UUID, user identityentity.User, uniqueEntries []identityentity.UniqueAttributeEntry, passwordHash string) (identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[realmID] == nil {
		m.users[realmID] = make(map[uuid.UUID]identityentity.User)
		m.uniques[realmID] = make(map[uuid.UUID][]identityentity.UniqueAttributeEntry)
		m.creds[realmID] = make(map[uuid.UUID]string)
	}
	for _, entry := range uniqueEntries {
		for _, existing := range m.uniques[realmID] {
			for _, ex := range existing {
				if ex.AttributeID == entry.AttributeID && ex.NormalizedValue == entry.NormalizedValue {
					return identityentity.User{}, identityentity.ErrDuplicateAttribute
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

func (m *memIdentityRepo) GetUserByID(_ context.Context, realmID, userID uuid.UUID) (identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	u.Attributes = maps.Clone(u.Attributes)
	return u, nil
}

func (m *memIdentityRepo) ListUsers(_ context.Context, realmID uuid.UUID, _, _ int) ([]identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]identityentity.User, 0, len(m.users[realmID]))
	for _, u := range m.users[realmID] {
		out = append(out, u)
	}
	return out, nil
}

func (m *memIdentityRepo) UpdateUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []identityentity.UniqueAttributeEntry) (identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}
	u.Attributes = maps.Clone(attrs)
	u.SchemaVersion = schemaVersion
	u.Version++
	m.users[realmID][userID] = u
	m.uniques[realmID][userID] = slices.Clone(uniqueEntries)
	return u, nil
}

func (m *memIdentityRepo) DisableUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int) (identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[realmID][userID]
	u.Enabled = false
	u.Version++
	m.users[realmID][userID] = u
	return u, nil
}

func (m *memIdentityRepo) DeleteUser(context.Context, uuid.UUID, uuid.UUID, int) error {
	return nil
}

func (m *memIdentityRepo) FindByLoginIdentifier(_ context.Context, realmID uuid.UUID, _ int, candidateValues []outbound.LoginCandidate) (identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for uid, entries := range m.uniques[realmID] {
		for _, e := range entries {
			if e.IsLoginIdentifier && slices.Contains(candidateValues, outbound.LoginCandidate{AttributeID: e.AttributeID, Value: e.NormalizedValue}) {
				u := m.users[realmID][uid]
				u.Attributes = maps.Clone(u.Attributes)
				return u, nil
			}
		}
	}
	return identityentity.User{}, identityentity.ErrUserNotFound
}

func (m *memIdentityRepo) SetEmailVerified(_ context.Context, realmID, userID uuid.UUID, verified bool) (identityentity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	u.EmailVerifiedAt = nil
	if verified {
		now := time.Now().UTC()
		u.EmailVerifiedAt = &now
	}
	m.users[realmID][userID] = u
	return u, nil
}

type memAuthRepo struct {
	mu       sync.Mutex
	idRepo   *memIdentityRepo
	sessions map[uuid.UUID]map[uuid.UUID]authentity.Session
}

func newMemAuthRepo(idRepo *memIdentityRepo) *memAuthRepo {
	return &memAuthRepo{
		idRepo:   idRepo,
		sessions: make(map[uuid.UUID]map[uuid.UUID]authentity.Session),
	}
}

func (m *memAuthRepo) GetPasswordCredential(_ context.Context, realmID, userID uuid.UUID) (string, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	h, ok := m.idRepo.creds[realmID][userID]
	if !ok {
		return "", authentity.ErrInvalidCredentials
	}
	return h, nil
}

func (m *memAuthRepo) UpdatePasswordCredential(_ context.Context, realmID, userID uuid.UUID, verifiedHash, newHash string) error {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	if verifiedHash == "" || m.idRepo.creds[realmID][userID] != verifiedHash {
		return authentity.ErrInvalidCredentials
	}
	m.idRepo.creds[realmID][userID] = newHash
	return nil
}

func (m *memAuthRepo) CreateSession(_ context.Context, realmID uuid.UUID, session authentity.Session, verifiedHash, rehash string) error {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if verifiedHash != "" && m.idRepo.creds[realmID][session.UserID] != verifiedHash {
		return authentity.ErrInvalidCredentials
	}
	if rehash != "" {
		m.idRepo.creds[realmID][session.UserID] = rehash
	}
	if m.sessions[realmID] == nil {
		m.sessions[realmID] = make(map[uuid.UUID]authentity.Session)
	}
	m.sessions[realmID][session.ID] = session
	return nil
}

func (m *memAuthRepo) GetSessionByTokenHash(_ context.Context, realmID uuid.UUID, tokenHash []byte) (authentity.Session, identityentity.User, error) {
	m.mu.Lock()
	var found *authentity.Session
	for _, s := range m.sessions[realmID] {
		if slices.Equal(s.SessionTokenHash, tokenHash) {
			cp := s
			found = &cp
			break
		}
	}
	m.mu.Unlock()
	if found == nil {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
	}
	u, err := m.idRepo.GetUserByID(context.Background(), realmID, found.UserID)
	if err != nil {
		return authentity.Session{}, identityentity.User{}, authentity.ErrSessionInvalid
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

func (m *memAuthRepo) ListUserSessions(_ context.Context, realmID, userID uuid.UUID) ([]authentity.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []authentity.Session
	for _, s := range m.sessions[realmID] {
		if s.UserID == userID && s.RevokedAt == nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *memAuthRepo) RevokeSession(_ context.Context, realmID, sessionID, userID uuid.UUID) ([]authentity.LogoutTarget, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[realmID][sessionID]
	if !ok || s.UserID != userID || s.RevokedAt != nil {
		return nil, authentity.ErrSessionInvalid
	}
	now := time.Now().UTC()
	s.RevokedAt = &now
	m.sessions[realmID][sessionID] = s
	return nil, nil
}

func (m *memAuthRepo) ChangePassword(_ context.Context, realmID, userID, keepSessionID uuid.UUID, verifiedHash, newHash string) ([]authentity.LogoutTarget, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.idRepo.creds[realmID][userID] != verifiedHash {
		return nil, authentity.ErrInvalidCredentials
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

func (m *memAuthRepo) RevokeAllUserSessions(_ context.Context, realmID, userID uuid.UUID) ([]authentity.LogoutTarget, error) {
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

func (m *memAuthRepo) DeleteUserAccount(_ context.Context, realmID, userID, sessionID uuid.UUID, verifiedHash string) ([]authentity.LogoutTarget, error) {
	m.idRepo.mu.Lock()
	defer m.idRepo.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.idRepo.creds[realmID][userID] != verifiedHash {
		return nil, authentity.ErrInvalidCredentials
	}
	sess, ok := m.sessions[realmID][sessionID]
	if !ok || sess.UserID != userID || sess.RevokedAt != nil {
		return nil, authentity.ErrSessionInvalid
	}
	var targets []authentity.LogoutTarget
	for id, s := range m.sessions[realmID] {
		if s.UserID == userID && s.RevokedAt == nil {
			targets = append(targets, authentity.LogoutTarget{
				ClientID:  "app-web",
				URI:       "https://app.example.test/bcl",
				SessionID: id,
				UserID:    userID,
			})
			delete(m.sessions[realmID], id)
		}
	}
	delete(m.idRepo.users[realmID], userID)
	delete(m.idRepo.creds[realmID], userID)
	return targets, nil
}

func setupAuthTestService(t *testing.T, selfReg bool) (*Service, *identityusecase.Service, *memAuthRepo, *memIdentityRepo, realmentity.Realm) {
	t.Helper()
	ctx := context.Background()
	idRepo := newMemIdentityRepo()
	authRepo := newMemAuthRepo(idRepo)
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	indexHasher := cryptoadapter.NewHKDFIndexHasher(masterKey)
	auditSvc := auditusecase.NewService(&fakes.AuditRepository{})
	idSvc := identityusecase.NewService(idRepo, hasher, indexHasher, nil, nil, nil, nil)
	cat := ratelimit.DefaultCatalog()
	cat.Policies[outbound.PolicyAuthLoginFail] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimIPID: {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
			outbound.DimID:   {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
		},
	}
	cat.Policies[outbound.PolicyAuthLoginFailUser] = ratelimit.PolicySpec{
		Scope: ratelimit.ScopeLocal,
		Rules: map[string]ratelimit.Rule{
			outbound.DimUser: {Rate: rate.Limit(1.0 / 60.0), Burst: 5},
		},
	}
	rl, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	authSvc := NewService(ServiceDeps{
		Repo:        authRepo,
		Identity:    idSvc,
		Hasher:      hasher,
		Audit:       auditSvc,
		RateLimiter: rl,
	})

	settings := realmentity.DefaultSettings()
	settings.SelfRegistrationEnabled = selfReg
	testRealm := realmentity.Realm{
		ID:          uuid.NewV7(),
		Slug:        "acme",
		DisplayName: "Acme Corp",
		Status:      realmentity.StatusActive,
		Settings:    settings,
	}

	draft, err := idSvc.CreateSchemaDraft(ctx, testRealm.ID, nil, identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "name", Label: "Nome", Type: identityentity.TypeString, Required: true, EditableByUser: true, VisibleToUser: true},
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, EditableByUser: false, VisibleToUser: true},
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
	if _, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "A", "email": "a@example.com"}, "10.0.0.1", ""); !errors.Is(err, authentity.ErrRegistrationDisabled) {
		t.Fatalf("expected ErrRegistrationDisabled, got %v", err)
	}

	// Without e-mail delivery, enabling self-registration is still not enough.
	rl.Settings.SelfRegistrationEnabled = true
	if _, err := authSvc.RegisterSelf(ctx, rl, map[string]any{"name": "A", "email": "a@example.com"}, "10.0.0.1", ""); !errors.Is(err, authentity.ErrRegistrationDisabled) {
		t.Fatalf("expected ErrRegistrationDisabled without verification e-mail, got %v", err)
	}
	regRes := seedUserSession(t, authSvc, rl, map[string]any{"name": "Alice", "email": "alice@example.com"}, "alice-strong-password-15")

	// 2. Anti-enumeration: non-existent user vs wrong password return identical ErrInvalidCredentials
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "nobody@example.com", "any-password-here", "10.0.0.2", "ua"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for unknown user, got %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "wrong-password-15", "10.0.0.2", "ua"); !errors.Is(err, authentity.ErrInvalidCredentials) {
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
	if _, _, err := authSvc.ValidateSession(ctx, rl, regRes.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Fatalf("expected older session invalidated after password change, got %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, loginRes.RawSessionToken); err != nil {
		t.Fatalf("expected current session to remain valid, got %v", err)
	}

	// 4. Transparent rehash when cost parameters increase
	authSvc.hasher = cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 16384, Time: 2, Threads: 1, KeyLen: 32}, 2)
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "new-stronger-password-15", "10.0.0.4", "ua-3"); err != nil {
		t.Fatalf("AuthenticatePassword rehash: %v", err)
	}
	newStored := idRepo.creds[rl.ID][regRes.User.ID]
	if authSvc.hasher.NeedsRehash(newStored) {
		t.Fatalf("expected transparent rehash on login, hash still old: %s", newStored)
	}

	// 5. Disabled user cannot authenticate
	_, _ = idSvc.DisableUser(ctx, rl.ID, nil, regRes.User.ID, regRes.User.Version)
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "alice@example.com", "new-stronger-password-15", "10.0.0.5", "ua-4"); !errors.Is(err, authentity.ErrInvalidCredentials) {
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
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "mfa-check@example.test", password, "192.0.2.2", "test"); !errors.Is(err, authentity.ErrMFARequired) {
		t.Errorf("MFA-required realm accepted a password-only login: %v", err)
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, previous.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Errorf("MFA-required realm accepted a legacy password-only session: %v", err)
	}
	if count := len(repo.sessions[rl.ID]); count != 1 {
		t.Fatalf("MFA-required flows created unexpected sessions: %d", count)
	}
}

// seedUserSession creates a user with a password and a verified e-mail and opens an SSO session,
// standing in for the former password-based self-registration in tests that need a signed-in user.
func seedUserSession(t *testing.T, authSvc *Service, rl realmentity.Realm, attrs map[string]any, password string) authentity.AuthResult {
	t.Helper()
	ctx := context.Background()
	user, err := authSvc.identity.CreateUserWithOptions(ctx, rl.ID, "test", nil, attrs, password, inbound.CreateUserOptions{EmailVerified: true})
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	res, err := authSvc.issueSessionWithAMR(ctx, rl, user, "ua", "", "", []string{"pwd"}, "1")
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
	return res
}

func TestLoginRateLimitCountsIdentifierVariantsTogether(t *testing.T) {
	ctx := context.Background()
	authSvc, _, _, _, rl := setupAuthTestService(t, false)
	// The account rule allows 5 attempts per minute; each variant comes from a different IP so only
	// the account dimension can trip.
	variants := []string{"victim@example.com", "VICTIM@example.com", " Victim@Example.com ", "victim@EXAMPLE.com", "ｖictim@example.com"}
	for i, v := range variants {
		if _, err := authSvc.AuthenticatePassword(ctx, rl, v, "guess-password-0000", fmt.Sprintf("198.51.100.%d", i+1), "ua"); errors.Is(err, authentity.ErrRateLimited) {
			t.Fatalf("attempt %d limited too early", i+1)
		}
	}
	if _, err := authSvc.AuthenticatePassword(ctx, rl, "Victim@example.com", "guess-password-0000", "198.51.100.99", "ua"); !errors.Is(err, authentity.ErrRateLimited) {
		t.Fatalf("expected the 6th attempt on the same account to be limited regardless of spelling, got %v", err)
	}
}

type recordingLogoutNotifier struct {
	targets []authentity.LogoutTarget
}

func (n *recordingLogoutNotifier) NotifyLogout(_ context.Context, _ uuid.UUID, _ string, targets []authentity.LogoutTarget) {
	n.targets = append(n.targets, targets...)
}

type stubAccountMFA struct {
	enabled     bool
	verifyErr   error
	verifyCalls int
}

func (s *stubAccountMFA) EnrollTOTP(context.Context, realmentity.Realm, uuid.UUID, string) (authentity.TOTPEnrollment, error) {
	return authentity.TOTPEnrollment{}, nil
}
func (s *stubAccountMFA) ConfirmTOTP(context.Context, realmentity.Realm, uuid.UUID, string, *uuid.UUID) ([]string, error) {
	return nil, nil
}
func (s *stubAccountMFA) VerifyTOTP(context.Context, uuid.UUID, uuid.UUID, string) error { return nil }
func (s *stubAccountMFA) ConsumeRecoveryCode(context.Context, uuid.UUID, uuid.UUID, string) error {
	return nil
}
func (s *stubAccountMFA) VerifySecondFactor(_ context.Context, _, _ uuid.UUID, code string) error {
	s.verifyCalls++
	if s.verifyErr != nil {
		return s.verifyErr
	}
	if code != "654321" {
		return authentity.ErrInvalidMFACode
	}
	return nil
}
func (s *stubAccountMFA) Status(context.Context, uuid.UUID, uuid.UUID) (authentity.TOTPStatus, error) {
	return authentity.TOTPStatus{Enabled: s.enabled}, nil
}
func (s *stubAccountMFA) PendingEnrollment(context.Context, realmentity.Realm, uuid.UUID, string) (authentity.TOTPEnrollment, error) {
	return authentity.TOTPEnrollment{}, nil
}
func (s *stubAccountMFA) DisableTOTP(context.Context, realmentity.Realm, uuid.UUID) error { return nil }
func (s *stubAccountMFA) RenderQRPNG(string, int) ([]byte, error)                         { return nil, nil }

func TestDeleteOwnAccountSecurityReauthBackChannelAndAudit(t *testing.T) {
	ctx := context.Background()
	authSvc, idSvc, _, idRepo, rl := setupAuthTestService(t, false)
	auditRepo := &fakes.AuditRepository{}
	authSvc.audit = auditusecase.NewService(auditRepo)
	notifier := &recordingLogoutNotifier{}
	authSvc.notifier = notifier
	mfaStub := &stubAccountMFA{enabled: true}
	authSvc.mfa = mfaStub

	const password = "delete-me-strong-password-15"
	res := seedUserSession(t, authSvc, rl, map[string]any{"name": "Carlos", "email": "carlos@example.com"}, password)

	// 1. Disabled by default -> ErrSelfDeletionDisabled
	if err := authSvc.DeleteOwnAccount(ctx, rl, res.Session, password, "654321"); !errors.Is(err, authentity.ErrSelfDeletionDisabled) {
		t.Fatalf("expected ErrSelfDeletionDisabled when disabled, got %v", err)
	}

	// Enable self-deletion on realm
	rl.Settings.SelfDeletionEnabled = true

	// 2. Wrong password -> ErrInvalidCredentials, user preserved
	if err := authSvc.DeleteOwnAccount(ctx, rl, res.Session, "wrong-password-15", "654321"); !errors.Is(err, authentity.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if _, err := idSvc.GetUser(ctx, rl.ID, res.User.ID); err != nil {
		t.Fatalf("user must still exist after wrong password: %v", err)
	}

	// 3. Active MFA requires valid second factor
	if err := authSvc.DeleteOwnAccount(ctx, rl, res.Session, password, "000000"); !errors.Is(err, authentity.ErrInvalidMFACode) {
		t.Fatalf("expected ErrInvalidMFACode for bad MFA code, got %v", err)
	}
	if mfaStub.verifyCalls != 1 {
		t.Fatalf("expected VerifySecondFactor called once, got %d", mfaStub.verifyCalls)
	}

	// 4. Valid password + MFA deletes user, revokes sessions, fires back-channel logout, and audits user.self_deleted
	if err := authSvc.DeleteOwnAccount(ctx, rl, res.Session, password, "654321"); err != nil {
		t.Fatalf("DeleteOwnAccount failed: %v", err)
	}
	if _, exists := idRepo.users[rl.ID][res.User.ID]; exists {
		t.Fatal("user still present in repository after DeleteOwnAccount")
	}
	if _, _, err := authSvc.ValidateSession(ctx, rl, res.RawSessionToken); !errors.Is(err, authentity.ErrSessionInvalid) {
		t.Fatalf("session must be invalid after deletion, got %v", err)
	}
	if len(notifier.targets) != 1 || notifier.targets[0].UserID != res.User.ID {
		t.Fatalf("expected back-channel logout target for deleted user, got %+v", notifier.targets)
	}
	var audited bool
	for _, ev := range auditRepo.Events {
		if ev.EventType == "user.self_deleted" && ev.ResourceID == res.User.ID.String() {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("expected user.self_deleted audit event, got %+v", auditRepo.Events)
	}
}

type beforeMFAStatus struct {
	*stubAccountMFA
	before func()
}

func (m beforeMFAStatus) Status(ctx context.Context, r, u uuid.UUID) (authentity.TOTPStatus, error) {
	m.before()
	return m.stubAccountMFA.Status(ctx, r, u)
}

func TestPendingMFARehashChecksVerifiedHash(t *testing.T) {
	for _, scenario := range []string{"reset", "deleted", "unchanged"} {
		t.Run(scenario, func(t *testing.T) {
			svc, _, repo, ids, rl := setupAuthTestService(t, false)
			const email = "rehash@example.test"
			const password = "Synthetic-password-15"
			user := seedUserSession(t, svc, rl, map[string]any{"name": "Test", "email": email}, password).User
			rl.Settings.MFAPolicy = "required"
			svc.hasher = cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 16384, Time: 2, Threads: 1, KeyLen: 32}, 2)
			svc.mfa = beforeMFAStatus{&stubAccountMFA{}, func() {
				switch scenario {
				case "deleted":
					delete(ids.creds[rl.ID], user.ID)
				case "reset":
					ids.creds[rl.ID][user.ID] = "replacement"
				}
			}}
			_, err := svc.AuthenticatePassword(context.Background(), rl, email, password, "", "")
			got := ids.creds[rl.ID][user.ID]
			if scenario == "unchanged" {
				if !errors.Is(err, authentity.ErrMFASetupRequired) || svc.hasher.NeedsRehash(got) {
					t.Fatalf("expected successful rehash before enrollment: %v", err)
				}
			} else if !errors.Is(err, authentity.ErrInvalidCredentials) || scenario == "deleted" && got != "" || scenario == "reset" && got != "replacement" {
				t.Fatalf("stale rehash accepted: %v", err)
			}
			if len(repo.sessions[rl.ID]) != 1 {
				t.Fatal("session issued before MFA")
			}
		})
	}
}
