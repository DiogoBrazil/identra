package management

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type fakeUserAvatars struct {
	inbound.UserAvatarUseCase
	realmID uuid.UUID
	userID  uuid.UUID
	avatar  identityentity.Avatar
}

func (f *fakeUserAvatars) GetUserAvatar(_ context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error) {
	if realmID != f.realmID || userID != f.userID {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	return f.avatar, nil
}

func TestManagementRealmLogoURLAndUserAvatarDelivery(t *testing.T) {
	const (
		logoSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		avSHA   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		avToken = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"
		avBytes = "\x89PNG\r\n\x1a\nfake-png"
	)
	h := newHarness(
		[]string{cliententity.PermissionUsersRead, cliententity.PermissionRealmRead, cliententity.PermissionRealmWrite},
		cliententity.PermissionUsersRead, cliententity.PermissionRealmRead, cliententity.PermissionRealmWrite,
	)

	// Configure realm with custom logo.
	realmsWithLogo := &fakeRealmsWithLogo{
		fakeRealms: h.realms,
		logo:       &realmentity.LogoRef{SHA256: logoSHA},
	}
	h.identity.user.Avatar = &identityentity.AvatarRef{SHA256: avSHA, PublicToken: avToken}
	h.identity.schema = identityentity.SchemaVersion{
		Definition: identityentity.SchemaDefinition{
			Attributes: []identityentity.AttributeDefinition{
				{Name: "name", Type: identityentity.TypeString},
				{Name: "email", Type: identityentity.TypeEmail, LoginIdentifier: true},
				{Name: "cpf", Type: identityentity.TypeCPF, Sensitive: true},
				{Name: "avatar", Type: identityentity.TypeAvatar, VisibleToUser: true, PublicURL: false},
			},
		},
	}
	avatars := &fakeUserAvatars{
		realmID: h.realmID,
		userID:  h.identity.user.ID,
		avatar: identityentity.Avatar{
			ContentType: identityentity.AvatarContentType,
			Data:        []byte(avBytes),
			SHA256:      avSHA,
			PublicToken: avToken,
			Width:       256,
			Height:      256,
		},
	}
	h.h.deps.Realms = realmsWithLogo
	h.h.deps.UserAvatars = avatars

	// 1. GET /api/v1/realm exposes logo.url pointing to the versioned public logo endpoint.
	recRealm := h.do(http.MethodGet, "/api/v1/realm", "token-svc", "")
	if recRealm.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/realm = %d %s", recRealm.Code, recRealm.Body.String())
	}
	var gotRealm realmentity.Realm
	if err := json.Unmarshal(recRealm.Body.Bytes(), &gotRealm); err != nil {
		t.Fatal(err)
	}
	wantLogoURL := "https://sso/realms/acme/static/logo?v=" + logoSHA
	if gotRealm.Logo == nil || gotRealm.Logo.URL != wantLogoURL {
		t.Fatalf("realm logo = %+v, want url %q", gotRealm.Logo, wantLogoURL)
	}

	// 2. With public_url=false: GET /api/v1/users and GET /api/v1/users/{id} include avatar.sha256
	//    but NEVER avatar.url or PublicToken.
	recUserOff := h.do(http.MethodGet, "/api/v1/users/"+h.identity.user.ID.String(), "token-svc", "")
	if recUserOff.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users/{id} = %d %s", recUserOff.Code, recUserOff.Body.String())
	}
	if strings.Contains(recUserOff.Body.String(), avToken) {
		t.Fatalf("avatar public token leaked in JSON when public_url=false: %s", recUserOff.Body.String())
	}
	var userOff identityentity.User
	if err := json.Unmarshal(recUserOff.Body.Bytes(), &userOff); err != nil {
		t.Fatal(err)
	}
	if userOff.Avatar == nil || userOff.Avatar.SHA256 != avSHA || userOff.Avatar.URL != "" {
		t.Fatalf("unexpected user avatar when public_url=false: %+v", userOff.Avatar)
	}

	// 3. Authenticated M2M download GET /api/v1/users/{id}/avatar works even when public_url=false.
	recImg := h.do(http.MethodGet, "/api/v1/users/"+h.identity.user.ID.String()+"/avatar", "token-svc", "")
	if recImg.Code != http.StatusOK || recImg.Body.String() != avBytes {
		t.Fatalf("GET /api/v1/users/{id}/avatar = %d body=%q", recImg.Code, recImg.Body.String())
	}
	for name, want := range map[string]string{
		"Content-Type":            "image/png",
		"ETag":                    `"` + avSHA + `"`,
		"Cache-Control":           "private, no-cache",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
	} {
		if got := recImg.Header().Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	recImg304 := h.do(http.MethodGet, "/api/v1/users/"+h.identity.user.ID.String()+"/avatar", "token-svc", "", "If-None-Match", `"`+avSHA+`"`)
	if recImg304.Code != http.StatusNotModified || recImg304.Body.Len() != 0 {
		t.Fatalf("expected 304 Not Modified, got %d len=%d", recImg304.Code, recImg304.Body.Len())
	}
	recMissing := h.do(http.MethodGet, "/api/v1/users/"+uuid.NewV7().String()+"/avatar", "token-svc", "")
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("unknown user avatar: expected 404, got %d", recMissing.Code)
	}

	// 4. Enable public_url=true: GET /api/v1/users and GET /api/v1/users/{id} include avatar.url.
	h.identity.schema.Definition.Attributes[3].PublicURL = true
	wantAvatarURL := "https://sso/realms/acme/static/avatars/" + avToken

	recUserOn := h.do(http.MethodGet, "/api/v1/users/"+h.identity.user.ID.String(), "token-svc", "")
	if recUserOn.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users/{id} (public_url=true) = %d", recUserOn.Code)
	}
	var userOn identityentity.User
	if err := json.Unmarshal(recUserOn.Body.Bytes(), &userOn); err != nil {
		t.Fatal(err)
	}
	if userOn.Avatar == nil || userOn.Avatar.URL != wantAvatarURL {
		t.Fatalf("user avatar = %+v, want url %q", userOn.Avatar, wantAvatarURL)
	}

	recList := h.do(http.MethodGet, "/api/v1/users", "token-svc", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users = %d", recList.Code)
	}
	var listResp struct {
		Items []identityentity.User `json:"items"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Items) != 1 || listResp.Items[0].Avatar == nil || listResp.Items[0].Avatar.URL != wantAvatarURL {
		t.Fatalf("list users avatar = %+v, want url %q", listResp.Items, wantAvatarURL)
	}

	// 5. Missing identra:users:read permission returns 403 on avatar endpoint.
	hNoRead := newHarness([]string{cliententity.PermissionRealmRead}, cliententity.PermissionRealmRead)
	hNoRead.h.deps.UserAvatars = avatars
	if rec := hNoRead.do(http.MethodGet, "/api/v1/users/"+h.identity.user.ID.String()+"/avatar", "token-svc", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("missing users:read permission: expected 403, got %d", rec.Code)
	}
}

type fakeRealmsWithLogo struct {
	*fakeRealms
	logo *realmentity.LogoRef
}

func (f *fakeRealmsWithLogo) GetByID(ctx context.Context, id uuid.UUID) (realmentity.Realm, error) {
	rl, err := f.fakeRealms.GetByID(ctx, id)
	rl.Logo = f.logo
	return rl, err
}
