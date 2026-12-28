package adminhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/outbound/imaging"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

type fakeAvatarIdentity struct {
	*fakeIdentityUseCase
	sanitizer *imaging.AvatarSanitizer
	avatars   map[uuid.UUID]identityentity.Avatar
}

func newFakeAvatarIdentity() *fakeAvatarIdentity {
	return &fakeAvatarIdentity{
		fakeIdentityUseCase: newFakeIdentityUseCase(),
		sanitizer:           imaging.NewAvatarSanitizer(),
		avatars:             make(map[uuid.UUID]identityentity.Avatar),
	}
}

func (f *fakeAvatarIdentity) GetUserAvatar(_ context.Context, realmID, userID uuid.UUID) (identityentity.Avatar, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[realmID][userID]; !ok {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	av, ok := f.avatars[userID]
	if !ok {
		return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
	}
	return av, nil
}

func (f *fakeAvatarIdentity) GetUserAvatarByPublicToken(_ context.Context, realmID uuid.UUID, publicToken string) (identityentity.Avatar, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for uid := range f.users[realmID] {
		if av, ok := f.avatars[uid]; ok && av.PublicToken == publicToken {
			return av, nil
		}
	}
	return identityentity.Avatar{}, identityentity.ErrAvatarNotFound
}

func (f *fakeAvatarIdentity) SetUserAvatar(ctx context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, expectedVersion int, raw []byte, selfEdit bool) (identityentity.User, error) {
	sv, err := f.GetPublishedSchema(ctx, realmID)
	if err != nil {
		return identityentity.User{}, err
	}
	attr, ok := sv.Definition.AvatarAttribute()
	if !ok {
		return identityentity.User{}, identityentity.ErrAvatarNotEnabled
	}
	if selfEdit && (!attr.VisibleToUser || !attr.EditableByUser) {
		return identityentity.User{}, identityentity.ErrAvatarNotEditable
	}
	av, err := f.sanitizer.Sanitize(raw)
	if err != nil {
		return identityentity.User{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
		return identityentity.User{}, identityentity.ErrUserNotFound
	}
	if u.Version != expectedVersion {
		return identityentity.User{}, identityentity.ErrUserConflict
	}
	u.Avatar = &identityentity.AvatarRef{SHA256: av.SHA256}
	u.Version++
	f.users[realmID][userID] = u
	f.avatars[userID] = av
	return u, nil
}

func (f *fakeAvatarIdentity) RemoveUserAvatar(_ context.Context, realmID uuid.UUID, _ string, _ *uuid.UUID, userID uuid.UUID, expectedVersion int, _ bool) (identityentity.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[realmID][userID]
	if !ok {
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
	f.users[realmID][userID] = u
	delete(f.avatars, userID)
	return u, nil
}

func validAvatarPNG(t *testing.T, w, h int, shade uint8) []byte {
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

func TestAdminUserAvatarLifecycleAndSecurityHeaders(t *testing.T) {
	admins := newFakeAdminUseCase()
	realms := newFakeRealmUseCase()
	identities := newFakeAvatarIdentity()
	audit := newFakeAuditUseCase()

	handler := NewHandler(Deps{
		Admin:       admins,
		Realm:       realms,
		Identity:    identities,
		UserAvatars: identities,
		Audit:       audit,
	})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	h := &brandingHarness{t: t, mux: mux, admins: admins, realms: realms, audit: audit}
	if _, err := admins.BootstrapGlobalAdmin(context.Background(), "g@example.com", "global-admin-strong-password-1"); err != nil {
		t.Fatal(err)
	}
	sess := h.login("g@example.com", "global-admin-strong-password-1")

	rl, err := realms.Create(context.Background(), nil, inbound.CreateRealmParams{Slug: "acme", DisplayName: "Acme"})
	if err != nil {
		t.Fatal(err)
	}

	// Publish schema WITHOUT avatar first.
	draft1, err := identities.CreateSchemaDraft(context.Background(), rl.ID, nil, identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, VisibleToUser: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identities.PublishSchema(context.Background(), rl.ID, nil, draft1.VersionNumber); err != nil {
		t.Fatal(err)
	}
	user, err := identities.CreateUser(context.Background(), rl.ID, "administrator", nil, map[string]any{"email": "ana@example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}

	avatarPath := "/api/v1/admin/realms/" + rl.ID.String() + "/users/" + user.ID.String() + "/avatar"

	// Upload rejected with 409 when avatar attribute is not enabled in schema.
	recDisabled := h.do(sess, http.MethodPut, avatarPath, bytes.NewReader(validAvatarPNG(t, 128, 128, 0x33)),
		"X-CSRF-Token", sess.csrf, "If-Match", `"1"`)
	if recDisabled.Code != http.StatusConflict {
		t.Fatalf("expected 409 when avatar attribute disabled, got %d: %s", recDisabled.Code, recDisabled.Body.String())
	}

	// Enable avatar attribute in schema.
	draft2, err := identities.CreateSchemaDraft(context.Background(), rl.ID, nil, identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: identityentity.TypeEmail, Required: true, Unique: true, LoginIdentifier: true, VisibleToUser: true},
			{Name: "avatar", Label: "Foto", Type: identityentity.TypeAvatar, VisibleToUser: true, EditableByUser: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := identities.PublishSchema(context.Background(), rl.ID, nil, draft2.VersionNumber); err != nil {
		t.Fatal(err)
	}

	// Rejects missing If-Match (428), SVG (415), >2MiB (413), wrong version (412).
	if rec := h.do(sess, http.MethodPut, avatarPath, bytes.NewReader(validAvatarPNG(t, 128, 128, 0x33)), "X-CSRF-Token", sess.csrf); rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("expected 428 without If-Match, got %d", rec.Code)
	}
	if rec := h.do(sess, http.MethodPut, avatarPath, bytes.NewReader([]byte(`<svg onload="alert(1)"/>`)), "X-CSRF-Token", sess.csrf, "If-Match", `"1"`); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for SVG, got %d", rec.Code)
	}
	if rec := h.do(sess, http.MethodPut, avatarPath, bytes.NewReader(make([]byte, identityentity.MaxAvatarUploadBytes+10)), "X-CSRF-Token", sess.csrf, "If-Match", `"1"`); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >2MiB, got %d", rec.Code)
	}
	if rec := h.do(sess, http.MethodPut, avatarPath, bytes.NewReader(validAvatarPNG(t, 128, 128, 0x33)), "X-CSRF-Token", sess.csrf, "If-Match", `"99"`); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 for stale version, got %d", rec.Code)
	}

	// Valid upload succeeds and bumps version.
	recPut := h.do(sess, http.MethodPut, avatarPath, bytes.NewReader(validAvatarPNG(t, 320, 160, 0x88)),
		"X-CSRF-Token", sess.csrf, "If-Match", `"1"`)
	if recPut.Code != http.StatusOK {
		t.Fatalf("PUT avatar = %d: %s", recPut.Code, recPut.Body.String())
	}
	var updated identityentity.User
	if err := json.Unmarshal(recPut.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Avatar == nil || len(updated.Avatar.SHA256) != 64 || updated.Version != 2 {
		t.Fatalf("unexpected updated user: %+v", updated)
	}

	// GET serves image with strict private security headers and ETag / 304.
	recGet := h.do(sess, http.MethodGet, avatarPath, nil)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET avatar = %d", recGet.Code)
	}
	if recGet.Header().Get("Content-Type") != "image/png" ||
		recGet.Header().Get("Cache-Control") != "private, no-cache" ||
		recGet.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		recGet.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected GET headers: %v", recGet.Header())
	}
	etag := recGet.Header().Get("ETag")
	if etag != `"`+updated.Avatar.SHA256+`"` {
		t.Fatalf("ETag = %q, want %q", etag, `"`+updated.Avatar.SHA256+`"`)
	}
	if rec304 := h.do(sess, http.MethodGet, avatarPath, nil, "If-None-Match", etag); rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified, got %d", rec304.Code)
	}

	// Unauthenticated GET must fail closed with 401.
	if recUnauth := h.do(adminSession{}, http.MethodGet, avatarPath, nil); recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", recUnauth.Code)
	}

	// DELETE removes avatar and bumps version.
	recDel := h.do(sess, http.MethodDelete, avatarPath, nil, "X-CSRF-Token", sess.csrf, "If-Match", `"2"`)
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE avatar = %d: %s", recDel.Code, recDel.Body.String())
	}
	var removed identityentity.User
	_ = json.Unmarshal(recDel.Body.Bytes(), &removed)
	if removed.Avatar != nil || removed.Version != 3 {
		t.Fatalf("expected nil avatar and version 3, got %+v", removed)
	}
	if recMissing := h.do(sess, http.MethodGet, avatarPath, nil); recMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", recMissing.Code)
	}
}
