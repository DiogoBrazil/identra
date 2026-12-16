package oidc

import (
	"testing"
	"uuid"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func claimTestSubject(standard map[string]string) oidcentity.ClaimSubject {
	schema := identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "full_name", Type: identityentity.TypeString},
		{Name: "email", Type: identityentity.TypeEmail},
		{Name: "department", Type: identityentity.TypeString},
		{Name: "tax_id", Type: identityentity.TypeCPF, Sensitive: true},
		{Name: "birth", Type: identityentity.TypeDate},
	}}
	return oidcentity.ClaimSubject{
		UserID: uuid.NewV7(),
		Attributes: map[string]any{
			"full_name":  "Synthetic User",
			"email":      "user@example.test",
			"department": "engineering",
			"tax_id":     "000.000.000-00",
			"birth":      "1990-01-01",
			"role":       "admin", // undeclared: must never be released
		},
		Schema: &schema,
		Realm:  realmentity.Settings{StandardClaims: standard},
	}
}

func TestBuildClaimsStandardClaimsFollowRealmMappingAndScopes(t *testing.T) {
	sub := claimTestSubject(map[string]string{"name": "full_name", "email": "email", "birthdate": "birth"})
	c := cliententity.Client{}

	got := oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationUserInfo)
	if got["email"] != "user@example.test" || got["name"] != nil || got["birthdate"] != nil {
		t.Fatalf("email scope must release only email, got %v", got)
	}
	got = oidcentity.BuildClaims(sub, c, []string{"openid", "profile", "email"}, cliententity.DestinationUserInfo)
	if got["name"] != "Synthetic User" || got["birthdate"] != "1990-01-01" {
		t.Fatalf("profile scope must release mapped profile claims, got %v", got)
	}
	if len(oidcentity.BuildClaims(sub, c, []string{"openid", "profile", "email"}, cliententity.DestinationIDToken)) != 0 {
		t.Fatal("standard claims must not reach the ID token unless the client opts in")
	}
	if len(oidcentity.BuildClaims(sub, c, []string{"openid", "profile", "email"}, cliententity.DestinationAccessToken)) != 0 {
		t.Fatal("standard claims must not reach the access token unless the client opts in")
	}

	c.Settings.StandardClaimsInIDToken = true
	c.Settings.StandardClaimsInAccessToken = true
	if oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationIDToken)["email"] != "user@example.test" {
		t.Fatal("opted-in ID token must carry standard claims")
	}
	if oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationAccessToken)["email"] != "user@example.test" {
		t.Fatal("opted-in JWT access token must carry standard claims")
	}
	c.Settings.AccessTokenFormat = cliententity.AccessTokenFormatOpaque
	if len(oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationAccessToken)) != 0 {
		t.Fatal("opaque access tokens never carry claims")
	}
}

func TestBuildClaimsRejectsSensitiveIncompatibleAndUndeclaredSources(t *testing.T) {
	// name -> sensitive attribute, email -> non-email type, nickname -> undeclared attribute.
	sub := claimTestSubject(map[string]string{"name": "tax_id", "email": "full_name", "nickname": "role"})
	got := oidcentity.BuildClaims(sub, cliententity.Client{}, []string{"openid", "profile", "email"}, cliententity.DestinationUserInfo)
	if len(got) != 0 {
		t.Fatalf("sensitive, type-incompatible and undeclared sources must be ignored, got %v", got)
	}

	c := cliententity.Client{Settings: cliententity.Settings{ClaimMappings: []cliententity.ClaimMapping{
		{SourceAttribute: "tax_id", TargetClaim: "tax", RequiredScope: "openid", Destinations: []string{cliententity.DestinationUserInfo}},
		{SourceAttribute: "role", TargetClaim: "role_claim", RequiredScope: "openid", Destinations: []string{cliententity.DestinationUserInfo}},
		{SourceAttribute: "department", TargetClaim: "sub", RequiredScope: "openid", Destinations: []string{cliententity.DestinationUserInfo}},
	}}}
	if got := oidcentity.BuildClaims(sub, c, []string{"openid"}, cliententity.DestinationUserInfo); len(got) != 0 {
		t.Fatalf("sensitive/undeclared sources and reserved targets must be ignored, got %v", got)
	}
}

func TestBuildClaimsCustomMappingsRespectDestinationsAndScope(t *testing.T) {
	sub := claimTestSubject(map[string]string{})
	c := cliententity.Client{Settings: cliententity.Settings{ClaimMappings: []cliententity.ClaimMapping{
		{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org", Destinations: []string{cliententity.DestinationAccessToken}},
		{SourceAttribute: "department", TargetClaim: "team", RequiredScope: "org"}, // legacy: ID token + UserInfo
	}}}

	if got := oidcentity.BuildClaims(sub, c, []string{"openid"}, cliententity.DestinationAccessToken); len(got) != 0 {
		t.Fatalf("mappings require their scope, got %v", got)
	}
	at := oidcentity.BuildClaims(sub, c, []string{"openid", "org"}, cliententity.DestinationAccessToken)
	if at["dept"] != "engineering" || at["team"] != nil {
		t.Fatalf("access token must carry only mappings targeting it, got %v", at)
	}
	ui := oidcentity.BuildClaims(sub, c, []string{"openid", "org"}, cliententity.DestinationUserInfo)
	if ui["team"] != "engineering" || ui["dept"] != nil {
		t.Fatalf("userinfo must carry only mappings targeting it, got %v", ui)
	}
	id := oidcentity.BuildClaims(sub, c, []string{"openid", "org"}, cliententity.DestinationIDToken)
	if id["team"] != "engineering" {
		t.Fatalf("legacy mappings keep reaching the ID token, got %v", id)
	}
}

func TestBuildClaimsLegacyRealmMappingAndMissingSchema(t *testing.T) {
	sub := claimTestSubject(nil) // nil keeps same-name mapping
	got := oidcentity.BuildClaims(sub, cliententity.Client{}, []string{"openid", "email", "profile"}, cliententity.DestinationUserInfo)
	if got["email"] != "user@example.test" || got["name"] != nil {
		t.Fatalf("legacy mapping must release same-name attributes only, got %v", got)
	}
	sub.Schema = nil
	if got := oidcentity.BuildClaims(sub, cliententity.Client{}, []string{"openid", "email"}, cliententity.DestinationUserInfo); len(got) != 0 {
		t.Fatalf("without a published schema nothing is released, got %v", got)
	}
}

func TestBuildClaimsReleasesEmailVerifiedWithEmail(t *testing.T) {
	sub := claimTestSubject(map[string]string{"email": "email"})
	sub.Realm.RecoveryEmailAttribute = "email"
	c := cliententity.Client{}

	got := oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationUserInfo)
	if got["email_verified"] != false {
		t.Fatalf("unverified user must carry email_verified=false, got %v", got)
	}
	sub.EmailVerified = true
	if got := oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationUserInfo); got["email_verified"] != true {
		t.Fatalf("verified user must carry email_verified=true, got %v", got)
	}
	if got := oidcentity.BuildClaims(sub, c, []string{"openid", "profile"}, cliententity.DestinationUserInfo); got["email_verified"] != nil {
		t.Fatalf("email_verified requires the email scope, got %v", got)
	}
	sub.Realm.RecoveryEmailAttribute = "other_email"
	if got := oidcentity.BuildClaims(sub, c, []string{"openid", "email"}, cliententity.DestinationUserInfo); got["email_verified"] != false {
		t.Fatalf("an address other than the verified one is never reported verified, got %v", got)
	}
}

func TestBuildClaimsRejectsUserEditableCustomClaimMapping(t *testing.T) {
	sub := claimTestSubject(map[string]string{})
	sub.Schema.Attributes = append(sub.Schema.Attributes, identityentity.AttributeDefinition{
		Name: "self_group", Type: identityentity.TypeString, EditableByUser: true, VisibleToUser: true,
	})
	sub.Attributes["self_group"] = "admins"
	c := cliententity.Client{Settings: cliententity.Settings{ClaimMappings: []cliententity.ClaimMapping{
		{SourceAttribute: "self_group", TargetClaim: "groups", RequiredScope: "openid", Destinations: []string{cliententity.DestinationUserInfo, cliententity.DestinationIDToken, cliententity.DestinationAccessToken}},
	}}}
	if got := oidcentity.BuildClaims(sub, c, []string{"openid"}, cliententity.DestinationUserInfo); got["groups"] != nil {
		t.Fatalf("user-editable attribute must never be released as a custom claim, got %v", got)
	}
}
