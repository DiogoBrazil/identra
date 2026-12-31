package authhttp

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/sessioncookie"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/imaging"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

type avatarTestEnv struct {
	*testEnv
	sanitizer *imaging.AvatarSanitizer
	avatars   map[uuid.UUID]identityentity.Avatar
}

func newAvatarTestEnv() *avatarTestEnv {
	return &avatarTestEnv{
		testEnv:   newTestEnv(true),
		sanitizer: imaging.NewAvatarSanitizer(),
		avatars:   make(map[uuid.UUID]identityentity.Avatar),
	}
}

func (e *avatarTestEnv) RegisterSelfWithAvatar(ctx context.Context, rl realmentity.Realm, attrs map[string]any, rawAvatar []byte, clientIP, authRequestID string) (identityentity.User, error) {
	e.mu.Lock()
	e.lastClientIP = clientIP
	sv := e.schema
	e.mu.Unlock()
	if !rl.Settings.SelfRegistrationEnabled {
		return identityentity.User{}, identityentity.ErrAvatarNotEnabled
	}
	var sanitized *identityentity.Avatar
	if len(rawAvatar) > 0 {
		attr, ok := sv.Definition.AvatarAttribute()
		if !ok || !attr.OnRegistration() {
			return identityentity.User{}, identityentity.ErrAvatarNotEnabled
		}
		av, err := e.sanitizer.Sanitize(rawAvatar)
		if err != nil {
			return identityentity.User{}, err
		}
		tok, err := identityentity.NewAvatarPublicToken()
		if err != nil {
			return identityentity.User{}, err
		}
		av.PublicToken = tok
		sanitized = &av
	}
	u, err := e.CreateUserWithOptions(ctx, rl.ID, "self_registration", nil, attrs, "", inbound.CreateUserOptions{})
	if err != nil {
		return identityentity.User{}, err
	}
	if sanitized != nil {
		e.mu.Lock()
		u.Avatar = &identityentity.AvatarRef{SHA256: sanitized.SHA256, PublicToken: sanitized.PublicToken}
		e.users[u.ID] = u
		e.avatars[u.ID] = *sanitized
		e.mu.Unlock()
	}
	if err := e.SendVerification(ctx, rl, u, "user", &u.ID, authRequestID); err != nil {
		return u, err
	}
	return u, nil
}

func (e *avatarTestEnv) GetUserAvatar(_ context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != realmID {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	av, ok := e.avatars[userID]
	if !ok {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	return av, nil
}

func (e *avatarTestEnv) GetUserAvatarByPublicToken(_ context.Context, realmID uuid.UUID, publicToken string) (identityentity.Avatar, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	attr, ok := e.schema.Definition.AvatarAttribute()
	if !ok || !attr.PublicURL {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	for uid, av := range e.avatars {
		if u, ok := e.users[uid]; ok && u.RealmID == realmID && av.PublicToken == publicToken {
			return av, nil
		}
	}
	return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
}

func (e *avatarTestEnv) SetUserAvatar(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, expectedVersion int, raw []byte, selfEdit bool) (identityentity.User, error) {
	e.mu.Lock()
	sv := e.schema
	e.mu.Unlock()
	attr, ok := sv.Definition.AvatarAttribute()
	if !ok {
		return identityentity.User{}, identityentity.ErrAvatarNotEnabled
	}
	if selfEdit && (!attr.VisibleToUser || !attr.EditableByUser) {
		return identityentity.User{}, identityentity.ErrAvatarNotEditable
	}
	av, err := e.sanitizer.Sanitize(raw)
	if err != nil {
		return identityentity.User{}, err
	}
	tok, err := identityentity.NewAvatarPublicToken()
	if err != nil {
		return identityentity.User{}, err
	}
	av.PublicToken = tok
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != realmID {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}
	u.Avatar = &identityentity.AvatarRef{SHA256: av.SHA256, PublicToken: av.PublicToken}
	u.Version++
	e.users[userID] = u
	e.avatars[userID] = av
	return u, nil
}

func (e *avatarTestEnv) RemoveUserAvatar(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, expectedVersion int, selfEdit bool) (identityentity.User, error) {
	e.mu.Lock()
	sv := e.schema
	e.mu.Unlock()
	if selfEdit {
		attr, ok := sv.Definition.AvatarAttribute()
		if !ok {
			return identityentity.User{}, identityentity.ErrAvatarNotEnabled
		}
		if !attr.VisibleToUser || !attr.EditableByUser {
			return identityentity.User{}, identityentity.ErrAvatarNotEditable
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	u, ok := e.users[userID]
	if !ok || u.RealmID != realmID {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}
	if u.Avatar == nil {
		return identityentity.User{}, identityentity.ErrAvatarNotFound
	}
	u.Avatar = nil
	u.Version++
	e.users[userID] = u
	delete(e.avatars, userID)
	return u, nil
}

func makeAvatarPNG(t *testing.T, w, h int, shade uint8) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: shade, G: uint8(x % 256), B: uint8(y % 256), A: 0xFF})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func buildMultipart(t *testing.T, fields map[string]string, fileField, fileName string, fileBytes []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if fileField != "" {
		part, err := mw.CreateFormFile(fileField, fileName)
		if err != nil {
			t.Fatal(err)
		}
		if len(fileBytes) > 0 {
			if _, err := part.Write(fileBytes); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func TestRegistrationAndAccountProfileAvatarFlows(t *testing.T) {
	env := newAvatarTestEnv()
	rl := env.realm
	rl.Settings.SelfRegistrationEnabled = true
	rl.Settings.RecoveryEmailAttribute = "email"
	env.enableVerification(&rl)
	env.realm = rl
	env.schema.Definition.Attributes = append(env.schema.Definition.Attributes, identityentity.AttributeDefinition{
		ID:             uuid.NewV7(),
		Name:           "avatar",
		Label:          "Foto de perfil",
		Type:           identityentity.TypeAvatar,
		Required:       false,
		VisibleToUser:  true,
		EditableByUser: true,
	})

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		UserAvatars:  env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Verification: env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. GET /register shows optional multipart avatar picker and allows img-src 'self' blob:.
	wRegGet := httptest.NewRecorder()
	mux.ServeHTTP(wRegGet, httptest.NewRequest(http.MethodGet, "/realms/acme/register", nil))
	if wRegGet.Code != http.StatusOK {
		t.Fatalf("GET /register = %d", wRegGet.Code)
	}
	if csp := wRegGet.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self' blob:") {
		t.Fatalf("expected blob: in img-src CSP, got %q", csp)
	}
	if body := wRegGet.Body.String(); !strings.Contains(body, `enctype="multipart/form-data"`) || !strings.Contains(body, `name="avatar"`) || strings.Contains(body, `avatar-file-input visually-hidden`) {
		t.Fatalf("register page missing valid multipart avatar picker")
	}
	var regCSRFCookie *http.Cookie
	for _, c := range wRegGet.Result().Cookies() {
		if c.Name == sessioncookie.AuthCSRFCookieName {
			regCSRFCookie = c
		}
	}

	// 2. POST /register with invalid avatar (SVG) rejects with 415 and keeps entered fields.
	svgBody, svgCT := buildMultipart(t, map[string]string{
		"_csrf":      regCSRFCookie.Value,
		"attr_email": "svg@example.com",
		"attr_name":  "SVG User",
	}, "avatar", "evil.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))
	reqSVG := httptest.NewRequest(http.MethodPost, "/realms/acme/register", svgBody)
	reqSVG.Header.Set("Content-Type", svgCT)
	reqSVG.AddCookie(regCSRFCookie)
	wSVG := httptest.NewRecorder()
	mux.ServeHTTP(wSVG, reqSVG)
	if wSVG.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for SVG avatar on register, got %d", wSVG.Code)
	}
	if !strings.Contains(wSVG.Body.String(), "svg@example.com") {
		t.Fatal("expected register form to preserve entered email after avatar error")
	}

	// 3. POST /register WITHOUT selecting any photo (empty file part) succeeds (optional!).
	noPhotoBody, noPhotoCT := buildMultipart(t, map[string]string{
		"_csrf":      regCSRFCookie.Value,
		"attr_email": "nophoto@example.com",
		"attr_name":  "Sem Foto",
	}, "avatar", "", nil)
	reqNoPhoto := httptest.NewRequest(http.MethodPost, "/realms/acme/register", noPhotoBody)
	reqNoPhoto.Header.Set("Content-Type", noPhotoCT)
	reqNoPhoto.AddCookie(regCSRFCookie)
	wNoPhoto := httptest.NewRecorder()
	mux.ServeHTTP(wNoPhoto, reqNoPhoto)
	if wNoPhoto.Code != http.StatusOK {
		t.Fatalf("expected 200 registering without photo, got %d: %s", wNoPhoto.Code, wNoPhoto.Body.String())
	}

	// 4. POST /register WITH valid photo succeeds and attaches avatar atomically.
	withPhotoBody, withPhotoCT := buildMultipart(t, map[string]string{
		"_csrf":      regCSRFCookie.Value,
		"attr_email": "withphoto@example.com",
		"attr_name":  "Com Foto",
	}, "avatar", "me.png", makeAvatarPNG(t, 200, 140, 0x44))
	reqWithPhoto := httptest.NewRequest(http.MethodPost, "/realms/acme/register", withPhotoBody)
	reqWithPhoto.Header.Set("Content-Type", withPhotoCT)
	reqWithPhoto.AddCookie(regCSRFCookie)
	wWithPhoto := httptest.NewRecorder()
	mux.ServeHTTP(wWithPhoto, reqWithPhoto)
	if wWithPhoto.Code != http.StatusOK {
		t.Fatalf("expected 200 registering with photo, got %d: %s", wWithPhoto.Code, wWithPhoto.Body.String())
	}
	registeredUser, err := env.LookupByLoginIdentifier(context.Background(), env.realm.ID, "withphoto@example.com")
	if err != nil || registeredUser.Avatar == nil {
		t.Fatalf("expected registered user to have avatar attached: err=%v user=%+v", err, registeredUser)
	}

	// 5. Account portal: unauthenticated GET /account/avatar must redirect to login (never public).
	wUnauthAvatar := httptest.NewRecorder()
	mux.ServeHTTP(wUnauthAvatar, httptest.NewRequest(http.MethodGet, "/realms/acme/account/avatar", nil))
	if wUnauthAvatar.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect for unauthenticated /account/avatar, got %d", wUnauthAvatar.Code)
	}

	// 6. Seed verified user session and test /account avatar upload, serve, replace and remove.
	authRes := env.seedUserSession(t, env.realm, map[string]any{"email": "ana@example.com", "name": "Ana Silva"}, "strong-password-15+")
	ssoCookie := &http.Cookie{Name: sessioncookie.UserSessionCookieName, Value: authRes.RawSessionToken}
	csrfCookie := &http.Cookie{Name: sessioncookie.AuthCSRFCookieName, Value: authRes.RawCSRFToken}

	// Upload avatar from account portal.
	upBody, upCT := buildMultipart(t, map[string]string{"_csrf": csrfCookie.Value, "version": "1"},
		"avatar", "profile.png", makeAvatarPNG(t, 300, 300, 0x99))
	reqUp := httptest.NewRequest(http.MethodPost, "/realms/acme/account/avatar", upBody)
	reqUp.Header.Set("Content-Type", upCT)
	reqUp.AddCookie(ssoCookie)
	reqUp.AddCookie(csrfCookie)
	wUp := httptest.NewRecorder()
	mux.ServeHTTP(wUp, reqUp)
	if wUp.Code != http.StatusSeeOther || !strings.Contains(wUp.Header().Get("Location"), "notice=avatar_updated") {
		t.Fatalf("POST /account/avatar = %d loc=%q body=%s", wUp.Code, wUp.Header().Get("Location"), wUp.Body.String())
	}

	// Profile page renders avatar image in sidebar and photo section.
	reqProfile := httptest.NewRequest(http.MethodGet, "/realms/acme/account?tab=profile", nil)
	reqProfile.AddCookie(ssoCookie)
	reqProfile.AddCookie(csrfCookie)
	wProfile := httptest.NewRecorder()
	mux.ServeHTTP(wProfile, reqProfile)
	if wProfile.Code != http.StatusOK ||
		!strings.Contains(wProfile.Body.String(), "/realms/acme/account/avatar?v=") ||
		!strings.Contains(wProfile.Body.String(), "data-sidebar-avatar") ||
		strings.Contains(wProfile.Body.String(), "avatar-file-input visually-hidden") ||
		strings.Contains(wProfile.Body.String(), "avatar-preview-lg") {
		t.Fatalf("unexpected profile page avatar markup, status=%d", wProfile.Code)
	}

	ana, _ := env.LookupByLoginIdentifier(context.Background(), env.realm.ID, "ana@example.com")
	if ana.Avatar == nil {
		t.Fatal("expected Ana to have avatar")
	}

	// Authenticated GET /account/avatar?v=sha256 serves private immutable PNG with strict headers + 304.
	reqImg := httptest.NewRequest(http.MethodGet, "/realms/acme/account/avatar?v="+ana.Avatar.SHA256, nil)
	reqImg.AddCookie(ssoCookie)
	wImg := httptest.NewRecorder()
	mux.ServeHTTP(wImg, reqImg)
	if wImg.Code != http.StatusOK ||
		wImg.Header().Get("Content-Type") != "image/png" ||
		wImg.Header().Get("Cache-Control") != "private, max-age=31536000, immutable" ||
		wImg.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("unexpected GET /account/avatar response: %d headers=%v", wImg.Code, wImg.Header())
	}
	req304 := httptest.NewRequest(http.MethodGet, "/realms/acme/account/avatar?v="+ana.Avatar.SHA256, nil)
	req304.AddCookie(ssoCookie)
	req304.Header.Set("If-None-Match", wImg.Header().Get("ETag"))
	w304 := httptest.NewRecorder()
	mux.ServeHTTP(w304, req304)
	if w304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 on matching ETag, got %d", w304.Code)
	}

	// Remove avatar returns 303 with notice=avatar_removed and subsequent GET returns 404.
	rmForm := url.Values{"_csrf": {csrfCookie.Value}, "version": {"2"}}
	reqRm := httptest.NewRequest(http.MethodPost, "/realms/acme/account/avatar/remove", strings.NewReader(rmForm.Encode()))
	reqRm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRm.AddCookie(ssoCookie)
	reqRm.AddCookie(csrfCookie)
	wRm := httptest.NewRecorder()
	mux.ServeHTTP(wRm, reqRm)
	if wRm.Code != http.StatusSeeOther || !strings.Contains(wRm.Header().Get("Location"), "notice=avatar_removed") {
		t.Fatalf("POST /account/avatar/remove = %d loc=%q", wRm.Code, wRm.Header().Get("Location"))
	}
	reqImgAfter := httptest.NewRequest(http.MethodGet, "/realms/acme/account/avatar", nil)
	reqImgAfter.AddCookie(ssoCookie)
	wImgAfter := httptest.NewRecorder()
	mux.ServeHTTP(wImgAfter, reqImgAfter)
	if wImgAfter.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after avatar removal, got %d", wImgAfter.Code)
	}

	// 7. When avatar attribute is read-only (editable_by_user=false), user cannot upload (403).
	env.mu.Lock()
	for i := range env.schema.Definition.Attributes {
		if env.schema.Definition.Attributes[i].Type == identityentity.TypeAvatar {
			env.schema.Definition.Attributes[i].EditableByUser = false
		}
	}
	env.mu.Unlock()
	roBody, roCT := buildMultipart(t, map[string]string{"_csrf": csrfCookie.Value, "version": "3"},
		"avatar", "ro.png", makeAvatarPNG(t, 128, 128, 0x55))
	reqRO := httptest.NewRequest(http.MethodPost, "/realms/acme/account/avatar", roBody)
	reqRO.Header.Set("Content-Type", roCT)
	reqRO.AddCookie(ssoCookie)
	reqRO.AddCookie(csrfCookie)
	wRO := httptest.NewRecorder()
	mux.ServeHTTP(wRO, reqRO)
	if wRO.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when avatar is read-only, got %d", wRO.Code)
	}
}

func TestPublicUserAvatarEndpointLifecycleAndHeaders(t *testing.T) {
	env := newAvatarTestEnv()
	rl := env.realm
	env.schema.Definition.Attributes = append(env.schema.Definition.Attributes, identityentity.AttributeDefinition{
		ID:             uuid.NewV7(),
		Name:           "avatar",
		Label:          "Foto de perfil",
		Type:           identityentity.TypeAvatar,
		VisibleToUser:  true,
		EditableByUser: true,
		PublicURL:      false,
	})

	h, err := NewHandler(Deps{
		Auth:         env,
		Identity:     env,
		UserAvatars:  env,
		Realms:       mapRealmReader{rl.Slug: rl},
		Verification: env,
		CookieSecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	u, err := env.CreateUserWithOptions(context.Background(), rl.ID, "admin", nil, map[string]any{"email": "pub@example.com", "name": "Pub"}, "", inbound.CreateUserOptions{})
	if err != nil {
		t.Fatal(err)
	}
	u, err = env.SetUserAvatar(context.Background(), rl.ID, "admin", nil, u.ID, u.Version, makeAvatarPNG(t, 128, 128, 0x33), false)
	if err != nil {
		t.Fatal(err)
	}
	firstToken := u.Avatar.PublicToken
	if !identityentity.ValidAvatarPublicToken(firstToken) {
		t.Fatalf("invalid generated token: %q", firstToken)
	}

	// 1. Default public_url=false: endpoint must return 404.
	wDisabled := get(mux, "/realms/acme/static/avatars/"+firstToken)
	if wDisabled.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when public_url=false, got %d", wDisabled.Code)
	}

	// 2. Enable public_url=true: returns 200 with cross-origin + immutable + sandbox CSP, and 304 on ETag.
	env.mu.Lock()
	for i := range env.schema.Definition.Attributes {
		if env.schema.Definition.Attributes[i].Type == identityentity.TypeAvatar {
			env.schema.Definition.Attributes[i].PublicURL = true
		}
	}
	env.mu.Unlock()

	wOK := get(mux, "/realms/acme/static/avatars/"+firstToken)
	if wOK.Code != http.StatusOK || wOK.Body.Len() == 0 {
		t.Fatalf("expected 200 PNG, got %d len=%d", wOK.Code, wOK.Body.Len())
	}
	for name, want := range map[string]string{
		"Content-Type":                 "image/png",
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "default-src 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "cross-origin",
		"Cache-Control":                "public, max-age=31536000, immutable",
		"ETag":                         `"` + u.Avatar.SHA256 + `"`,
	} {
		if got := wOK.Header().Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}

	w304 := get(mux, "/realms/acme/static/avatars/"+firstToken, "If-None-Match", `"`+u.Avatar.SHA256+`"`)
	if w304.Code != http.StatusNotModified || w304.Body.Len() != 0 {
		t.Fatalf("expected 304 Not Modified, got %d len=%d", w304.Code, w304.Body.Len())
	}

	// 3. Invalid token syntax and nested paths return 404.
	for _, bad := range []string{"short", "bad/nested", "invalid$token$12345678901234567890123456789"} {
		if w := get(mux, "/realms/acme/static/avatars/"+bad); w.Code != http.StatusNotFound {
			t.Fatalf("bad token %q: expected 404, got %d", bad, w.Code)
		}
	}

	// 4. Replacing photo rotates token: old URL immediately returns 404, new URL returns 200.
	u, err = env.SetUserAvatar(context.Background(), rl.ID, "admin", nil, u.ID, u.Version, makeAvatarPNG(t, 128, 128, 0x88), false)
	if err != nil {
		t.Fatal(err)
	}
	secondToken := u.Avatar.PublicToken
	if secondToken == firstToken {
		t.Fatal("expected public token to rotate on upload")
	}
	if wOld := get(mux, "/realms/acme/static/avatars/"+firstToken); wOld.Code != http.StatusNotFound {
		t.Fatalf("old token after rotation: expected 404, got %d", wOld.Code)
	}
	if wNew := get(mux, "/realms/acme/static/avatars/"+secondToken); wNew.Code != http.StatusOK {
		t.Fatalf("new token after rotation: expected 200, got %d", wNew.Code)
	}

	// 5. Turning public_url back off revokes the active URL immediately.
	env.mu.Lock()
	for i := range env.schema.Definition.Attributes {
		if env.schema.Definition.Attributes[i].Type == identityentity.TypeAvatar {
			env.schema.Definition.Attributes[i].PublicURL = false
		}
	}
	env.mu.Unlock()
	if wOff := get(mux, "/realms/acme/static/avatars/"+secondToken); wOff.Code != http.StatusNotFound {
		t.Fatalf("after turning public_url off: expected 404, got %d", wOff.Code)
	}
}
