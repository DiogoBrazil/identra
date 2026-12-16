package adminhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

func TestAdminIdentitySchemaAndUserEndpoints(t *testing.T) {
	ctx := context.Background()
	adminUC := newFakeAdminUseCase()
	realmUC := newFakeRealmUseCase()
	identityUC := newFakeIdentityUseCase()
	auditUC := newFakeAuditUseCase()

	handler := NewHandler(Deps{
		Admin:    adminUC,
		Realm:    realmUC,
		Identity: identityUC,
		Audit:    auditUC,
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	_, _ = adminUC.BootstrapGlobalAdmin(ctx, "global@example.com", "global-admin-strong-password-1")
	loginRes, err := adminUC.Authenticate(ctx, "global@example.com", "global-admin-strong-password-1", "", "")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	cookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: loginRes.RawSessionToken}

	realmA, err := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "company-a", DisplayName: "Company A"})
	if err != nil {
		t.Fatalf("create realmA: %v", err)
	}
	realmB, err := realmUC.Create(ctx, &loginRes.Actor.AdminID, inbound.CreateRealmParams{Slug: "company-b", DisplayName: "Company B"})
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

	identityUC.publishErr = &identityentity.BlockingAttributesError{Names: []string{"nickname", "phone"}}
	blocked := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/user-schema/drafts/2/publish", "", cookie, loginRes.RawCSRFToken, "")
	if blocked.Code != 409 || !bytes.Contains(blocked.Body.Bytes(), []byte(`"blocking_attributes":["nickname","phone"]`)) {
		t.Fatalf("removal diagnostic: %d %s", blocked.Code, blocked.Body.String())
	}
	identityUC.publishErr = nil
	// 2. Create user in Realm A
	userBody := `{"attributes":{"name":"Ana","cpf":"000.000.001-91"},"password":"strong-user-passphrase-15"}`
	recUser := doReq(http.MethodPost, "/api/v1/admin/realms/"+realmA.ID.String()+"/users", userBody, cookie, loginRes.RawCSRFToken, "")
	if recUser.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating user, got %d: %s", recUser.Code, recUser.Body.String())
	}
	var createdUser identityentity.User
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
		Items []identityentity.User `json:"items"`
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
	var verifiedUser identityentity.User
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
		identityentity.User
		VerificationEmailSent bool `json:"verification_email_sent"`
	}
	_ = json.Unmarshal(recVerifiedUser.Body.Bytes(), &created2)
	if recVerifiedUser.Code != http.StatusCreated || !created2.EmailVerified() || created2.VerificationEmailSent {
		t.Fatalf("expected verified user without e-mail, got %d: %s", recVerifiedUser.Code, recVerifiedUser.Body.String())
	}

	if rec := doReq(http.MethodGet, userPath, "", cookie, "", ""); rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte("000.000.001-91")) {
		t.Fatalf("admin detail %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmA.ID.String()+"/users?limit=500", "", cookie, "", ""); rec.Code != 400 {
		t.Fatalf("limit: %d", rec.Code)
	}
	handler.realmSvc = nil
	if rec := doReq(http.MethodPatch, userPath, `{"attributes":{"name":"Changed"}}`, cookie, loginRes.RawCSRFToken, `"2"`); rec.Code != 503 {
		t.Fatalf("missing realm service: %d", rec.Code)
	}
	handler.realmSvc = realmUC
	// 6. Realm Admin of Realm A gets 403 on Realm B users endpoint
	adminUC.AddRealmAdmin("ra-id@example.com", "realm-admin-strong-password-1", realmA.ID)
	raLogin, _ := adminUC.Authenticate(ctx, "ra-id@example.com", "realm-admin-strong-password-1", "", "")
	raCookie := &http.Cookie{Name: sessioncookie.AdminSessionCookieName, Value: raLogin.RawSessionToken}

	recCross := doReq(http.MethodGet, "/api/v1/admin/realms/"+realmB.ID.String()+"/users", "", raCookie, "", "")
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-realm access for realm_admin, got %d", recCross.Code)
	}
}
