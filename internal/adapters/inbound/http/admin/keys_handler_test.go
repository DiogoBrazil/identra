package adminhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

func TestAdminRealmKeyRotationAndNoPrivateLeak(t *testing.T) {
	ctx := context.Background()
	adminUC := newFakeAdminUseCase()
	realmUC := newFakeRealmUseCase()
	keyUC := newFakeKeyUseCase()
	auditUC := newFakeAuditUseCase()

	handler := NewHandler(Deps{
		Admin: adminUC,
		Realm: realmUC,
		Key:   keyUC,
		Audit: auditUC,
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, _ := adminUC.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "", "")
	cookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: loginRes.RawSessionToken}

	realmA, _ := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "keys-a", DisplayName: "Keys A"})
	realmB, _ := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "keys-b", DisplayName: "Keys B"})

	// Seed initial key in keyUC
	_, _ = keyUC.RotateRealmKey(ctx, realmA.ID, &loginRes.Actor.AdminID, keyentity.RotationPeriodic, time.Hour)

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

	keysAfterPer, _ := keyUC.ListRealmKeys(ctx, realmA.ID)
	if len(keysAfterPer) != 2 || keysAfterPer[0].Status != keyentity.StatusActive || keysAfterPer[1].Status != keyentity.StatusVerifyOnly {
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
		Items []keyentity.RealmKeyMetadata `json:"items"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listBody)
	if len(listBody.Items) != 3 || listBody.Items[0].Status != keyentity.StatusActive || listBody.Items[1].Status != keyentity.StatusRevoked || listBody.Items[2].Status != keyentity.StatusRevoked {
		t.Fatalf("expected prior keys revoked after emergency rotation, got %+v", listBody.Items)
	}

	// 3. Cross-realm 403 for realm_admin
	adminUC.AddRealmAdmin("ra-keys@example.com", "realm-admin-strong-password-1", realmA.ID)
	raLogin, _ := adminUC.Authenticate(ctx, "ra-keys@example.com", "realm-admin-strong-password-1", "", "")
	raCookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: raLogin.RawSessionToken}

	reqCross := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/keys", nil)
	reqCross.AddCookie(raCookie)
	recCross := httptest.NewRecorder()
	mux.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm key access, got %d", recCross.Code)
	}
}
