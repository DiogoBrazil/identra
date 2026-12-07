package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

type memAuditRepo struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memAuditRepo) Record(_ context.Context, event audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if event.ID == uuid.Nil {
		event.ID = uuid.New()
	}
	m.events = append(m.events, event)
	return nil
}

func (m *memAuditRepo) RecordTx(ctx context.Context, _ database.DBTX, event audit.Event) error {
	return m.Record(ctx, event)
}

func (m *memAuditRepo) List(_ context.Context, filter audit.ListFilter) ([]audit.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]audit.Event, 0)
	for i := len(m.events) - 1; i >= 0; i-- {
		ev := m.events[i]
		if filter.RealmID == nil && ev.RealmID != nil {
			continue
		}
		if filter.RealmID != nil && (ev.RealmID == nil || *ev.RealmID != *filter.RealmID) {
			continue
		}
		if filter.EventType != "" && ev.EventType != filter.EventType {
			continue
		}
		if filter.Outcome != "" && ev.Outcome != filter.Outcome {
			continue
		}
		out = append(out, ev)
	}
	if filter.Offset >= len(out) {
		return []audit.Event{}, nil
	}
	end := filter.Offset + filter.Limit
	if end > len(out) {
		end = len(out)
	}
	return out[filter.Offset:end], nil
}

func TestAdminAuditEndpointsAuthorizationAndFilters(t *testing.T) {
	ctx := context.Background()
	adminRepo := newMemoryAdminRepo()
	realmRepo := newMemoryRealmRepo()
	auditRepo := &memAuditRepo{}
	auditSvc := audit.NewService(auditRepo)

	masterKey := []byte("0123456789abcdef0123456789abcdef")
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	cipher, _ := crypto.NewEnvelopeCipher(masterKey)
	adminSvc := NewService(adminRepo, hasher, cipher, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)

	handler := NewHandler(adminSvc, realmSvc, nil, nil, auditSvc, false)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminSvc.BootstrapGlobalAdmin(ctx, "global-audit@example.com", "global-admin-strong-password-1")
	globalLogin, _ := adminSvc.Authenticate(ctx, "global-audit@example.com", "global-admin-strong-password-1", "")
	globalCookie := &http.Cookie{Name: AdminSessionCookieName, Value: globalLogin.RawSessionToken}

	realmA, _ := realmSvc.Create(ctx, &globalLogin.Actor.AdminID, realm.CreateParams{Slug: "audit-a", DisplayName: "Audit A"})
	realmB, _ := realmSvc.Create(ctx, &globalLogin.Actor.AdminID, realm.CreateParams{Slug: "audit-b", DisplayName: "Audit B"})

	// Create a realm_admin scoped only to realmA
	raHash, _ := hasher.Hash(ctx, "realm-admin-strong-password-1")
	raID := uuid.New()
	_, _ = adminRepo.CreateAdmin(ctx, Administrator{ID: raID, Email: "ra-audit@example.com", PasswordHash: raHash, Enabled: true, Version: 1}, audit.Event{})
	_ = adminRepo.AssignRealmAdmin(ctx, raID, realmA.ID, audit.Event{})
	raLogin, _ := adminSvc.Authenticate(ctx, "ra-audit@example.com", "realm-admin-strong-password-1", "")
	raCookie := &http.Cookie{Name: AdminSessionCookieName, Value: raLogin.RawSessionToken}

	_ = auditSvc.Record(ctx, audit.Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ActorID:      &globalLogin.Actor.AdminID,
		ResourceType: "admin_session",
		Outcome:      audit.OutcomeSuccess,
	})
	_ = auditSvc.Record(ctx, audit.Event{
		RealmID:      &realmA.ID,
		EventType:    "user.login",
		ActorType:    "user",
		ResourceType: "session",
		Outcome:      audit.OutcomeSuccess,
	})
	_ = auditSvc.Record(ctx, audit.Event{
		RealmID:      &realmA.ID,
		EventType:    "user.login",
		ActorType:    "user",
		ResourceType: "session",
		Outcome:      audit.OutcomeFailure,
	})

	// 1. realm_admin cannot read global audit events (403)
	reqGlobalDenied := httptest.NewRequest(http.MethodGet, "/api/v1/admin/audit-events", nil)
	reqGlobalDenied.AddCookie(raCookie)
	recGlobalDenied := httptest.NewRecorder()
	mux.ServeHTTP(recGlobalDenied, reqGlobalDenied)
	if recGlobalDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for realm_admin on global audit-events, got %d", recGlobalDenied.Code)
	}

	// 2. realm_admin cannot read realmB audit events (403)
	reqCrossDenied := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/audit-events", nil)
	reqCrossDenied.AddCookie(raCookie)
	recCrossDenied := httptest.NewRecorder()
	mux.ServeHTTP(recCrossDenied, reqCrossDenied)
	if recCrossDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for realm_admin on cross-realm audit-events, got %d", recCrossDenied.Code)
	}

	// 3. realm_admin can list realmA audit events with query filters
	reqRealmOK := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmA.ID.String()+"/audit-events?event_type=user.login&outcome=failure", nil)
	reqRealmOK.AddCookie(raCookie)
	recRealmOK := httptest.NewRecorder()
	mux.ServeHTTP(recRealmOK, reqRealmOK)
	if recRealmOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on realmA audit-events, got %d: %s", recRealmOK.Code, recRealmOK.Body.String())
	}
	var realmResp struct {
		Items []audit.Event `json:"items"`
	}
	if err := json.Unmarshal(recRealmOK.Body.Bytes(), &realmResp); err != nil {
		t.Fatalf("decode realmResp: %v", err)
	}
	if len(realmResp.Items) != 1 || realmResp.Items[0].Outcome != audit.OutcomeFailure {
		t.Fatalf("expected 1 failure user.login event, got %+v", realmResp.Items)
	}

	// 4. global_admin can list global audit events
	reqGlobalOK := httptest.NewRequest(http.MethodGet, "/api/v1/admin/audit-events?event_type=admin.login", nil)
	reqGlobalOK.AddCookie(globalCookie)
	recGlobalOK := httptest.NewRecorder()
	mux.ServeHTTP(recGlobalOK, reqGlobalOK)
	if recGlobalOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on global audit-events, got %d: %s", recGlobalOK.Code, recGlobalOK.Body.String())
	}
	var globalResp struct {
		Items []audit.Event `json:"items"`
	}
	if err := json.Unmarshal(recGlobalOK.Body.Bytes(), &globalResp); err != nil {
		t.Fatalf("decode globalResp: %v", err)
	}
	if len(globalResp.Items) == 0 {
		t.Fatal("expected at least 1 admin.login global event")
	}

	// 5. invalid outcome returns 400 ProblemDetail
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/admin/audit-events?outcome=bogus", nil)
	reqBad.AddCookie(globalCookie)
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid outcome, got %d", recBad.Code)
	}
}
