package adminhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
)

func TestAdminClientEndpointsSecretRotationAndCrossRealm(t *testing.T) {
	ctx := context.Background()
	adminUC := newFakeAdminUseCase()
	realmUC := newFakeRealmUseCase()
	clientUC := newFakeClientUseCase()
	auditUC := newFakeAuditUseCase()

	handler := NewHandler(Deps{
		Admin:  adminUC,
		Realm:  realmUC,
		Client: clientUC,
		Audit:  auditUC,
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, _ := adminUC.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "", "")
	cookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: loginRes.RawSessionToken}

	realmA, _ := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "company-a", DisplayName: "Company A"})
	realmB, _ := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "company-b", DisplayName: "Company B"})

	doReq := func(method, path, body string, c *http.Cookie, csrf, ifMatch string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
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

	// 1. Create confidential client without generating a shared secret.
	recCreate := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients",
		`{"client_id":"portal-web","name":"Portal Web","client_type":"confidential","redirect_uris":["https://portal.example.com/cb"]}`,
		cookie, loginRes.RawCSRFToken, "")
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating client, got %d: %s", recCreate.Code, recCreate.Body.String())
	}
	var createResp inbound.CreateClientResult
	_ = json.Unmarshal(recCreate.Body.Bytes(), &createResp)
	if strings.Contains(recCreate.Body.String(), "client_secret") {
		t.Fatal("confidential client creation must not return client_secret")
	}

	// 2. Reject reserved claim mapping
	recBadClaim := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients",
		`{"client_id":"bad-app","name":"Bad","client_type":"public","redirect_uris":["https://app.example.com/cb"],"settings":{"claim_mappings":[{"source_attribute":"role","target_claim":"iss","required_scope":"profile"}]}}`,
		cookie, loginRes.RawCSRFToken, "")
	if recBadClaim.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on reserved claim mapping, got %d", recBadClaim.Code)
	}

	// 3. Stale If-Match returns 412
	recStale := doReq(http.MethodPatch, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String(),
		`{"name":"Portal v2"}`, cookie, loginRes.RawCSRFToken, `"99"`)
	if recStale.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 on stale If-Match, got %d", recStale.Code)
	}

	// 4. Legacy secret rotation is removed.
	recRot := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String()+"/secrets/rotate",
		`{"grace_period_seconds":60}`, cookie, loginRes.RawCSRFToken, "")
	if recRot.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for removed secret rotation, got %d", recRot.Code)
	}
	// 5. Cross-realm 403 for realm_admin
	adminUC.AddRealmAdmin("ra-cl@example.com", "realm-admin-strong-password-1", realmA.ID)
	raLogin, _ := adminUC.Authenticate(ctx, "ra-cl@example.com", "realm-admin-strong-password-1", "", "")
	raCookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: raLogin.RawSessionToken}

	recCross := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/clients", "", raCookie, "", "")
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm access for realm_admin, got %d", recCross.Code)
	}

	// 6. Disable client via POST /disable -> 200, then reactivate via PATCH -> 200
	clientPath := "/api/v1/admin/realms/" + realmA.ID.String() + "/clients/" + createResp.Client.ID.String()
	recDisable := doReq(http.MethodPost, clientPath+"/disable", "", cookie, loginRes.RawCSRFToken, `"1"`)
	if recDisable.Code != http.StatusOK {
		t.Fatalf("expected 200 disabling client, got %d: %s", recDisable.Code, recDisable.Body.String())
	}
	var disabledClient cliententity.Client
	_ = json.Unmarshal(recDisable.Body.Bytes(), &disabledClient)
	if disabledClient.Status != cliententity.StatusDisabled || disabledClient.Version != 2 {
		t.Fatalf("unexpected disabled client: %+v", disabledClient)
	}

	recEnable := doReq(http.MethodPatch, clientPath, `{"status":"active"}`, cookie, loginRes.RawCSRFToken, `"2"`)
	if recEnable.Code != http.StatusOK {
		t.Fatalf("expected 200 reactivating client, got %d: %s", recEnable.Code, recEnable.Body.String())
	}

	// 8. Client public key endpoints (register, list, revoke)
	recAddKey := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String()+"/keys",
		`{"purpose":"client_auth","kid":"k1","public_jwk":{"kty":"EC","crv":"P-256","x":"1","y":"2"}}`,
		cookie, loginRes.RawCSRFToken, "")
	if recAddKey.Code != http.StatusCreated {
		t.Fatalf("expected 201 registering client key, got %d: %s", recAddKey.Code, recAddKey.Body.String())
	}
	var regKey cliententity.ClientPublicKey
	_ = json.Unmarshal(recAddKey.Body.Bytes(), &regKey)
	recListKeys := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String()+"/keys",
		"", cookie, "", "")
	if recListKeys.Code != http.StatusOK {
		t.Fatalf("expected 200 listing client keys, got %d", recListKeys.Code)
	}
	recRevokeKey := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/clients/"+createResp.Client.ID.String()+"/keys/"+regKey.ID.String()+"/revoke",
		"", cookie, loginRes.RawCSRFToken, "")
	if recRevokeKey.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking client key, got %d", recRevokeKey.Code)
	}

	// 7. Cross-realm DELETE -> 403; stale If-Match DELETE -> 412; valid DELETE -> 204 & GET -> 404
	recCrossDel := doReq(http.MethodDelete, "/api/v1/admin/realms/"+realmB.ID.String()+"/clients/"+createResp.Client.ID.String(), "", raCookie, raLogin.RawCSRFToken, `"3"`)
	if recCrossDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm delete for realm_admin, got %d", recCrossDel.Code)
	}
	recStaleDel := doReq(http.MethodDelete, clientPath, "", cookie, loginRes.RawCSRFToken, `"99"`)
	if recStaleDel.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 stale If-Match delete, got %d", recStaleDel.Code)
	}
	recDel := doReq(http.MethodDelete, clientPath, "", cookie, loginRes.RawCSRFToken, `"3"`)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting client, got %d: %s", recDel.Code, recDel.Body.String())
	}
	recGet := doReq(http.MethodGet, clientPath, "", cookie, "", "")
	if recGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting client, got %d", recGet.Code)
	}
}
