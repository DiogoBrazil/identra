package adminhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

func TestAdminAuditEndpointsAuthorizationAndFilters(t *testing.T) {
	ctx := context.Background()
	adminUC := newFakeAdminUseCase()
	realmUC := newFakeRealmUseCase()
	auditUC := newFakeAuditUseCase()

	handler := NewHandler(Deps{
		Admin: adminUC,
		Realm: realmUC,
		Audit: auditUC,
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "global-audit@example.com", "global-admin-strong-password-1")
	globalLogin, _ := adminUC.Authenticate(ctx, "global-audit@example.com", "global-admin-strong-password-1", "", "")
	globalCookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: globalLogin.RawSessionToken}

	realmA, _ := realmUC.Create(ctx, &globalLogin.Actor.AdminID, inbound.CreateRealmParams{Slug: "audit-a", DisplayName: "Audit A"})
	realmB, _ := realmUC.Create(ctx, &globalLogin.Actor.AdminID, inbound.CreateRealmParams{Slug: "audit-b", DisplayName: "Audit B"})

	// Create a realm_admin scoped only to realmA
	adminUC.AddRealmAdmin("ra-audit@example.com", "realm-admin-strong-password-1", realmA.ID)
	raLogin, _ := adminUC.Authenticate(ctx, "ra-audit@example.com", "realm-admin-strong-password-1", "", "")
	raCookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: raLogin.RawSessionToken}

	_ = auditUC.Record(ctx, auditentity.Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ActorID:      &globalLogin.Actor.AdminID,
		ResourceType: "admin_session",
		Outcome:      auditentity.OutcomeSuccess,
	})
	_ = auditUC.Record(ctx, auditentity.Event{
		RealmID:      &realmA.ID,
		EventType:    "user.login",
		ActorType:    "user",
		ResourceType: "session",
		Outcome:      auditentity.OutcomeSuccess,
	})
	_ = auditUC.Record(ctx, auditentity.Event{
		RealmID:      &realmA.ID,
		EventType:    "user.login",
		ActorType:    "user",
		ResourceType: "session",
		Outcome:      auditentity.OutcomeFailure,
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
		Items []auditentity.Event `json:"items"`
	}
	if err := json.Unmarshal(recRealmOK.Body.Bytes(), &realmResp); err != nil {
		t.Fatalf("decode realmResp: %v", err)
	}
	if len(realmResp.Items) != 1 || realmResp.Items[0].Outcome != auditentity.OutcomeFailure {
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
		Items []auditentity.Event `json:"items"`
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
