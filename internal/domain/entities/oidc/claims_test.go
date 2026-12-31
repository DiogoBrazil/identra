package oidc

import (
	"slices"
	"testing"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func TestCustomClaimsFromEditableAttributes(t *testing.T) {
	schema := identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "email", Type: identityentity.TypeEmail, VisibleToUser: true, EditableByUser: true},
		{Name: "nickname", Type: identityentity.TypeString, VisibleToUser: true, EditableByUser: true},
		{Name: "department", Type: identityentity.TypeString, VisibleToUser: true},
	}}
	var c cliententity.Client
	for source, target := range map[string]string{"email": "user_email", "nickname": "nick", "department": "dept"} {
		c.Settings.ClaimMappings = append(c.Settings.ClaimMappings, cliententity.ClaimMapping{SourceAttribute: source, TargetClaim: target, RequiredScope: "profile"})
	}
	sub := ClaimSubject{
		Schema:        &schema,
		Attributes:    map[string]any{"email": "a@example.com", "nickname": "root", "department": "eng"},
		Realm:         realmentity.Settings{RecoveryEmailAttribute: "email"},
		EmailVerified: true,
	}

	got := BuildClaims(sub, c, []string{"profile"}, cliententity.DestinationIDToken)
	if got["user_email"] != "a@example.com" || got["dept"] != "eng" {
		t.Fatalf("verified e-mail and admin-managed attributes must be released: %v", got)
	}
	if _, ok := got["nick"]; ok {
		t.Fatalf("a value the user sets freely must be withheld: %v", got)
	}
	if blocked := BlockedClaimSources(sub, c); !slices.Equal(blocked, []string{"nickname"}) {
		t.Fatalf("blocked sources = %v, want only nickname", blocked)
	}

	sub.EmailVerified = false
	if _, ok := BuildClaims(sub, c, []string{"profile"}, cliententity.DestinationIDToken)["user_email"]; ok {
		t.Fatal("an editable e-mail that is not verified must be withheld")
	}
}

func TestPictureClaimFromAvatarPublicURL(t *testing.T) {
	const avatarURL = "https://sso.example.com/realms/acme/static/avatars/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	makeSchema := func(publicURL bool, extra ...identityentity.AttributeDefinition) *identityentity.SchemaDefinition {
		attrs := []identityentity.AttributeDefinition{
			{Name: "email", Type: identityentity.TypeEmail, VisibleToUser: true},
			{Name: "avatar", Type: identityentity.TypeAvatar, VisibleToUser: true, PublicURL: publicURL},
		}
		attrs = append(attrs, extra...)
		return &identityentity.SchemaDefinition{Attributes: attrs}
	}

	var client cliententity.Client
	client.Settings.StandardClaimsInIDToken = true

	// 1. Released under profile scope when public_url=true and AvatarPublicURL is set.
	sub := ClaimSubject{
		Schema:          makeSchema(true),
		Attributes:      map[string]any{"email": "ana@example.com"},
		AvatarPublicURL: avatarURL,
	}
	if got := BuildClaims(sub, client, []string{"openid", "profile"}, cliententity.DestinationUserInfo); got["picture"] != avatarURL {
		t.Fatalf("userinfo picture = %v, want %q", got["picture"], avatarURL)
	}
	if got := BuildClaims(sub, client, []string{"openid", "profile"}, cliententity.DestinationIDToken); got["picture"] != avatarURL {
		t.Fatalf("id_token picture = %v, want %q", got["picture"], avatarURL)
	}
	// Access token standard claims disabled by default.
	if got := BuildClaims(sub, client, []string{"openid", "profile"}, cliententity.DestinationAccessToken); got["picture"] != nil {
		t.Fatalf("access_token must not carry picture when StandardClaimsInAccessToken is false: %v", got)
	}

	// 2. Requires profile scope.
	if got := BuildClaims(sub, client, []string{"openid", "email"}, cliententity.DestinationUserInfo); got["picture"] != nil {
		t.Fatalf("picture must not be released without profile scope: %v", got)
	}

	// 3. Withheld when public_url=false even if AvatarPublicURL is populated.
	subDisabled := sub
	subDisabled.Schema = makeSchema(false)
	if got := BuildClaims(subDisabled, client, []string{"openid", "profile"}, cliententity.DestinationUserInfo); got["picture"] != nil {
		t.Fatalf("picture must not be released when public_url=false: %v", got)
	}

	// 4. Withheld when StandardClaims is explicitly empty ({}).
	subNoStd := sub
	subNoStd.Realm = realmentity.Settings{StandardClaims: map[string]string{}}
	if got := BuildClaims(subNoStd, client, []string{"openid", "profile"}, cliententity.DestinationUserInfo); got["picture"] != nil {
		t.Fatalf("picture must not be released when StandardClaims is explicitly empty: %v", got)
	}

	// 5. Explicit string attribute mapped to picture takes precedence.
	subOverride := ClaimSubject{
		Schema:          makeSchema(true, identityentity.AttributeDefinition{Name: "custom_pic", Type: identityentity.TypeString}),
		Attributes:      map[string]any{"email": "ana@example.com", "custom_pic": "https://cdn.example.com/u.png"},
		Realm:           realmentity.Settings{StandardClaims: map[string]string{"picture": "custom_pic"}},
		AvatarPublicURL: avatarURL,
	}
	if got := BuildClaims(subOverride, client, []string{"openid", "profile"}, cliententity.DestinationUserInfo); got["picture"] != "https://cdn.example.com/u.png" {
		t.Fatalf("explicit picture mapping should take precedence, got %v", got["picture"])
	}
}
