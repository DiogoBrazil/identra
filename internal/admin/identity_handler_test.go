package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type testIdentityRepo struct {
	mu      sync.Mutex
	schemas map[uuid.UUID][]identity.SchemaVersion
	users   map[uuid.UUID]map[uuid.UUID]identity.User
	uniques map[uuid.UUID]map[uuid.UUID][]identity.UniqueAttributeEntry
}

func newTestIdentityRepo() *testIdentityRepo {
	return &testIdentityRepo{
		schemas: make(map[uuid.UUID][]identity.SchemaVersion),
		users:   make(map[uuid.UUID]map[uuid.UUID]identity.User),
		uniques: make(map[uuid.UUID]map[uuid.UUID][]identity.UniqueAttributeEntry),
	}
}

func (m *testIdentityRepo) CreateSchemaDraft(_ context.Context, realmID uuid.UUID, def identity.SchemaDefinition, jsonSchema json.RawMessage, _ audit.Event) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sv := identity.SchemaVersion{
		ID:            uuid.New(),
		RealmID:       realmID,
		VersionNumber: len(m.schemas[realmID]) + 1,
		Status:        identity.SchemaStatusDraft,
		Definition:    def,
		JSONSchema:    jsonSchema,
		CreatedAt:     time.Now().UTC(),
	}
	m.schemas[realmID] = append(m.schemas[realmID], sv)
	return sv, nil
}

func (m *testIdentityRepo) GetPublishedSchema(_ context.Context, realmID uuid.UUID) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.Status == identity.SchemaStatusPublished {
			return sv, nil
		}
	}
	return identity.SchemaVersion{}, identity.ErrSchemaNotPublished
}

func (m *testIdentityRepo) GetSchemaVersion(_ context.Context, realmID uuid.UUID, versionNumber int) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sv := range m.schemas[realmID] {
		if sv.VersionNumber == versionNumber {
			return sv, nil
		}
	}
	return identity.SchemaVersion{}, identity.ErrSchemaNotFound
}

func (m *testIdentityRepo) CountUsers(_ context.Context, realmID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.users[realmID])), nil
}

func (m *testIdentityRepo) PublishSchema(_ context.Context, realmID uuid.UUID, versionNumber int, _ int, _ identity.UniqueReindexer, _ audit.Event) (identity.SchemaVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.schemas[realmID]
	for i := range list {
		if list[i].VersionNumber == versionNumber {
			now := time.Now().UTC()
			list[i].Status = identity.SchemaStatusPublished
			list[i].PublishedAt = &now
			return list[i], nil
		}
	}
	return identity.SchemaVersion{}, identity.ErrSchemaNotFound
}

func (m *testIdentityRepo) CreateUser(_ context.Context, realmID uuid.UUID, user identity.User, uniqueEntries []identity.UniqueAttributeEntry, _ string, _ audit.Event) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[realmID] == nil {
		m.users[realmID] = make(map[uuid.UUID]identity.User)
		m.uniques[realmID] = make(map[uuid.UUID][]identity.UniqueAttributeEntry)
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
	now := time.Now().UTC()
	user.CreatedAt = now
	user.UpdatedAt = now
	user.Attributes = maps.Clone(user.Attributes)
	m.users[realmID][user.ID] = user
	m.uniques[realmID][user.ID] = slices.Clone(uniqueEntries)
	return user, nil
}

func (m *testIdentityRepo) GetUserByID(_ context.Context, realmID, userID uuid.UUID) (identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identity.User{}, identity.ErrUserNotFound
	}
	u.Attributes = maps.Clone(u.Attributes)
	return u, nil
}

func (m *testIdentityRepo) ListUsers(_ context.Context, realmID uuid.UUID, _, _ int) ([]identity.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]identity.User, 0, len(m.users[realmID]))
	for _, u := range m.users[realmID] {
		u.Attributes = maps.Clone(u.Attributes)
		out = append(out, u)
	}
	return out, nil
}

func (m *testIdentityRepo) UpdateUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, attrs map[string]any, schemaVersion int, uniqueEntries []identity.UniqueAttributeEntry, _ audit.Event) (identity.User, error) {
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
	u.UpdatedAt = time.Now().UTC()
	m.users[realmID][userID] = u
	m.uniques[realmID][userID] = slices.Clone(uniqueEntries)
	return u, nil
}

func (m *testIdentityRepo) DisableUser(context.Context, uuid.UUID, uuid.UUID, int, audit.Event) (identity.User, error) {
	return identity.User{}, nil
}

func (m *testIdentityRepo) DeleteUser(_ context.Context, realmID, userID uuid.UUID, expectedVersion int, _ audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[realmID][userID]
	if !ok {
		return identity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identity.ErrUserConflict
	}
	delete(m.users[realmID], userID)
	delete(m.uniques[realmID], userID)
	return nil
}

func (m *testIdentityRepo) FindByLoginIdentifier(context.Context, uuid.UUID, int, []identity.LoginCandidate) (identity.User, error) {
	return identity.User{}, identity.ErrUserNotFound
}

func TestAdminIdentitySchemaAndUserEndpoints(t *testing.T) {
	ctx := context.Background()
	adminRepo := newMemoryAdminRepo()
	realmRepo := newMemoryRealmRepo()
	idRepo := newTestIdentityRepo()

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := crypto.NewEnvelopeCipher(masterKey)
	auditSvc := audit.NewService(noopAuditRepo{})
	adminSvc := NewService(adminRepo, hasher, cipher, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)
	identitySvc := identity.NewService(idRepo, hasher, masterKey)

	handler := NewHandler(adminSvc, realmSvc, identitySvc, nil, auditSvc, false)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminSvc.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, err := adminSvc.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	cookie := &http.Cookie{Name: AdminSessionCookieName, Value: loginRes.RawSessionToken}

	realmA, err := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "company-a", DisplayName: "Company A"})
	if err != nil {
		t.Fatalf("create realmA: %v", err)
	}
	realmB, err := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "company-b", DisplayName: "Company B"})
	if err != nil {
		t.Fatalf("create realmB: %v", err)
	}

	doReq := func(method, path, body string, c *http.Cookie, csrf, ifMatch string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != "" {
			buf.WriteString(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.AddCookie(c)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create & publish schema draft on Realm A
	schemaBody := `{"attributes":[{"name":"name","label":"Nome","type":"string","required":true,"editable_by_user":true,"visible_to_user":true},{"name":"cpf","label":"CPF","type":"cpf","required":true,"unique":true,"login_identifier":true,"sensitive":true}]}`
	recDraft := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/user-schema/drafts", schemaBody, cookie, loginRes.RawCSRFToken, "")
	if recDraft.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating draft, got %d: %s", recDraft.Code, recDraft.Body.String())
	}

	recPub := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/user-schema/drafts/1/publish", "", cookie, loginRes.RawCSRFToken, "")
	if recPub.Code != http.StatusOK {
		t.Fatalf("expected 200 publishing draft, got %d: %s", recPub.Code, recPub.Body.String())
	}

	// 2. Create user in Realm A
	userBody := `{"attributes":{"name":"Ana","cpf":"000.000.001-91"},"password":"strong-user-passphrase-15"}`
	recUser := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/users", userBody, cookie, loginRes.RawCSRFToken, "")
	if recUser.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating user, got %d: %s", recUser.Code, recUser.Body.String())
	}
	var createdUser identity.User
	_ = json.Unmarshal(recUser.Body.Bytes(), &createdUser)

	// 3. Duplicate CPF returns 409 Conflict
	recDup := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/users", userBody, cookie, loginRes.RawCSRFToken, "")
	if recDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate CPF, got %d: %s", recDup.Code, recDup.Body.String())
	}

	// 4. List users masks sensitive CPF
	recList := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmA.ID.String()+"/users", "", cookie, "", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 listing users, got %d", recList.Code)
	}
	var listResp struct {
		Items []identity.User `json:"items"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listResp)
	if len(listResp.Items) != 1 || listResp.Items[0].Attributes["cpf"] != "[SENSITIVE]" {
		t.Fatalf("expected cpf masked in list response, got %+v", listResp.Items)
	}

	// 5. Update with stale If-Match returns 412; valid If-Match returns 200
	recStale := doReq(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String()+"/users/"+createdUser.ID.String(), `{"attributes":{"name":"Ana Silva"}}`, cookie, loginRes.RawCSRFToken, `"99"`)
	if recStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale If-Match, got %d", recStale.Code)
	}
	recPatch := doReq(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String()+"/users/"+createdUser.ID.String(), `{"attributes":{"name":"Ana Silva"}}`, cookie, loginRes.RawCSRFToken, `"1"`)
	if recPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid user patch, got %d: %s", recPatch.Code, recPatch.Body.String())
	}

	// 5b. E-mail verification state: created unverified, toggled by PATCH, resend refused when verified.
	if createdUser.EmailVerified() {
		t.Fatal("user created without email_verified must start unverified")
	}
	userPath := "/api/v1/admin/realms/" + realmA.ID.String() + "/users/" + createdUser.ID.String()
	if rec := doReq(http.MethodPost, userPath+"/send-verification", "", cookie, loginRes.RawCSRFToken, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without e-mail delivery, got %d: %s", rec.Code, rec.Body.String())
	}
	recVerify := doReq(http.MethodPatch, userPath, `{"email_verified":true}`, cookie, loginRes.RawCSRFToken, `"2"`)
	var verifiedUser identity.User
	_ = json.Unmarshal(recVerify.Body.Bytes(), &verifiedUser)
	if recVerify.Code != http.StatusOK || !verifiedUser.EmailVerified() || verifiedUser.Version != 2 {
		t.Fatalf("expected PATCH email_verified to verify without a new version, got %d: %s", recVerify.Code, recVerify.Body.String())
	}
	if rec := doReq(http.MethodPost, userPath+"/send-verification", "", cookie, loginRes.RawCSRFToken, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 resending to a verified user, got %d", rec.Code)
	}
	recVerifiedUser := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/users",
		`{"attributes":{"name":"Bia","cpf":"000.000.002-72"},"email_verified":true}`, cookie, loginRes.RawCSRFToken, "")
	var created2 struct {
		identity.User
		VerificationEmailSent bool `json:"verification_email_sent"`
	}
	_ = json.Unmarshal(recVerifiedUser.Body.Bytes(), &created2)
	if recVerifiedUser.Code != http.StatusCreated || !created2.EmailVerified() || created2.VerificationEmailSent {
		t.Fatalf("expected verified user without e-mail, got %d: %s", recVerifiedUser.Code, recVerifiedUser.Body.String())
	}

	// 6. Realm Admin of Realm A gets 403 on Realm B users endpoint
	raHash, _ := hasher.Hash(ctx, "realm-admin-strong-password-1")
	raID := uuid.New()
	_, _ = adminRepo.CreateAdmin(ctx, Administrator{ID: raID, Email: "ra-id@example.com", PasswordHash: raHash, Enabled: true, Version: 1}, audit.Event{})
	_ = adminRepo.AssignRealmAdmin(ctx, raID, realmA.ID, audit.Event{})
	raLogin, _ := adminSvc.Authenticate(ctx, "ra-id@example.com", "realm-admin-strong-password-1", "")
	raCookie := &http.Cookie{Name: AdminSessionCookieName, Value: raLogin.RawSessionToken}

	recCross := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/users", "", raCookie, "", "")
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm access for realm_admin, got %d", recCross.Code)
	}
}

func (m *testIdentityRepo) SetEmailVerified(_ context.Context, realmID, userID uuid.UUID, verified bool, _ audit.Event) (identity.User, error) {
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
