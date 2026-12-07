package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type memKeyStoreRepo struct {
	mu   sync.Mutex
	keys map[uuid.UUID][]crypto.RealmKeyMetadata
}

func newMemKeyStoreRepo() *memKeyStoreRepo {
	return &memKeyStoreRepo{keys: make(map[uuid.UUID][]crypto.RealmKeyMetadata)}
}

func (m *memKeyStoreRepo) ListRealmKeys(_ context.Context, realmID uuid.UUID) ([]crypto.RealmKeyMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]crypto.RealmKeyMetadata, len(m.keys[realmID]))
	copy(out, m.keys[realmID])
	return out, nil
}

func (m *memKeyStoreRepo) RotateRealmKey(_ context.Context, realmID uuid.UUID, newKey crypto.GeneratedSigningKey, mode crypto.RotationMode, grace time.Duration, _ audit.Event) (crypto.RealmKeyMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	list := m.keys[realmID]
	for i := range list {
		if mode == crypto.RotationPeriodic && list[i].Status == crypto.KeyStatusActive {
			list[i].Status = crypto.KeyStatusVerifyOnly
			exp := now.Add(grace)
			list[i].ExpiresAt = &exp
		} else if mode == crypto.RotationEmergency && (list[i].Status == crypto.KeyStatusActive || list[i].Status == crypto.KeyStatusVerifyOnly) {
			list[i].Status = crypto.KeyStatusRevoked
			list[i].ExpiresAt = &now
		}
	}
	created := crypto.RealmKeyMetadata{
		ID:         uuid.New(),
		RealmID:    realmID,
		KID:        newKey.KID,
		Algorithm:  newKey.Algorithm,
		Status:     crypto.KeyStatusActive,
		PublicJWK:  newKey.PublicJWK,
		KeyVersion: 1,
		CreatedAt:  now,
	}
	m.keys[realmID] = append([]crypto.RealmKeyMetadata{created}, list...)
	return created, nil
}

func TestAdminRealmKeyRotationAndNoPrivateLeak(t *testing.T) {
	ctx := context.Background()
	adminRepo := newMemoryAdminRepo()
	realmRepo := newMemoryRealmRepo()
	keyRepo := newMemKeyStoreRepo()

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := crypto.NewEnvelopeCipher(masterKey)
	auditSvc := audit.NewService(noopAuditRepo{})
	adminSvc := NewService(adminRepo, hasher, cipher, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)

	handler := NewHandler(adminSvc, realmSvc, nil, nil, auditSvc, false)
	handler.SetKeyStore(keyRepo, cipher)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminSvc.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, _ := adminSvc.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "")
	cookie := &http.Cookie{Name: AdminSessionCookieName, Value: loginRes.RawSessionToken}

	realmA, _ := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "keys-a", DisplayName: "Keys A"})
	realmB, _ := realmSvc.Create(ctx, &loginRes.Actor.AdminID, realm.CreateParams{Slug: "keys-b", DisplayName: "Keys B"})

	// Seed initial key in keyRepo
	k0, _ := crypto.GenerateES256Key(cipher, realmA.ID.String())
	_, _ = keyRepo.RotateRealmKey(ctx, realmA.ID, *k0, crypto.RotationPeriodic, time.Hour, audit.Event{})

	// 1. Periodic rotation moves k0 -> verify_only and adds k1 as active
	reqPer := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/keys/rotate", bytes.NewBufferString(`{"mode":"periodic","grace_period_seconds":3600}`))
	reqPer.AddCookie(cookie)
	reqPer.Header.Set("X-CSRF-Token", loginRes.RawCSRFToken)
	recPer := httptest.NewRecorder()
	mux.ServeHTTP(recPer, reqPer)
	if recPer.Code != http.StatusOK {
		t.Fatalf("expected 200 on periodic rotate, got %d: %s", recPer.Code, recPer.Body.String())
	}
	if strings.Contains(recPer.Body.String(), `"d"`) || strings.Contains(recPer.Body.String(), "private_key") {
		t.Fatalf("private key material leaked in rotate response: %s", recPer.Body.String())
	}

	keysAfterPer, _ := keyRepo.ListRealmKeys(ctx, realmA.ID)
	if len(keysAfterPer) != 2 || keysAfterPer[0].Status != crypto.KeyStatusActive || keysAfterPer[1].Status != crypto.KeyStatusVerifyOnly {
		t.Fatalf("unexpected key states after periodic rotation: %+v", keysAfterPer)
	}

	// 2. Emergency rotation immediately revokes all prior active and verify_only keys
	reqEm := httptest.NewRequest(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/keys/rotate", bytes.NewBufferString(`{"mode":"emergency"}`))
	reqEm.AddCookie(cookie)
	reqEm.Header.Set("X-CSRF-Token", loginRes.RawCSRFToken)
	recEm := httptest.NewRecorder()
	mux.ServeHTTP(recEm, reqEm)
	if recEm.Code != http.StatusOK {
		t.Fatalf("expected 200 on emergency rotate, got %d", recEm.Code)
	}

	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmA.ID.String()+"/keys", nil)
	reqList.AddCookie(cookie)
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if strings.Contains(recList.Body.String(), `"d"`) || strings.Contains(recList.Body.String(), "private_key") {
		t.Fatalf("private key material leaked in list response: %s", recList.Body.String())
	}
	var listBody struct {
		Items []crypto.RealmKeyMetadata `json:"items"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listBody)
	if len(listBody.Items) != 3 || listBody.Items[0].Status != crypto.KeyStatusActive || listBody.Items[1].Status != crypto.KeyStatusRevoked || listBody.Items[2].Status != crypto.KeyStatusRevoked {
		t.Fatalf("expected prior keys revoked after emergency rotation, got %+v", listBody.Items)
	}

	// 3. Cross-realm 403 for realm_admin
	raHash, _ := hasher.Hash(ctx, "realm-admin-strong-password-1")
	raID := uuid.New()
	_, _ = adminRepo.CreateAdmin(ctx, Administrator{ID: raID, Email: "ra-keys@example.com", PasswordHash: raHash, Enabled: true, Version: 1}, audit.Event{})
	_ = adminRepo.AssignRealmAdmin(ctx, raID, realmA.ID, audit.Event{})
	raLogin, _ := adminSvc.Authenticate(ctx, "ra-keys@example.com", "realm-admin-strong-password-1", "")
	raCookie := &http.Cookie{Name: AdminSessionCookieName, Value: raLogin.RawSessionToken}

	reqCross := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/keys", nil)
	reqCross.AddCookie(raCookie)
	recCross := httptest.NewRecorder()
	mux.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm key access, got %d", recCross.Code)
	}
}
