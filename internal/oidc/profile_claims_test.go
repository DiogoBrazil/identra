package oidc

import (
	"testing"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

func claimTestSubject(standard map[string]string) ClaimSubject {
	schema := identity.SchemaDefinition{Attributes: []identity.AttributeDefinition{
		{Name: "full_name", Type: identity.TypeString},
		{Name: "email", Type: identity.TypeEmail},
		{Name: "department", Type: identity.TypeString},
		{Name: "tax_id", Type: identity.TypeCPF, Sensitive: true},
		{Name: "birth", Type: identity.TypeDate},
	}}
	return ClaimSubject{
		UserID: uuid.New(),
		Attributes: map[string]any{
			"full_name":  "Synthetic User",
			"email":      "user@example.test",
			"department": "engineering",
			"tax_id":     "000.000.000-00",
			"birth":      "1990-01-01",
			"role":       "admin", // undeclared: must never be released
		},
		Schema: &schema,
		Realm:  realm.Settings{StandardClaims: standard},
	}
}

func TestBuildClaimsStandardClaimsFollowRealmMappingAndScopes(t *testing.T) {
	sub := claimTestSubject(map[string]string{"name": "full_name", "email": "email", "birthdate": "birth"})
	c := client.Client{}

	got := BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationUserInfo)
	if got["email"] != "user@example.test" || got["name"] != nil || got["birthdate"] != nil {
		t.Fatalf("email scope must release only email, got %v", got)
	}
	got = BuildClaims(sub, c, []string{"openid", "profile", "email"}, client.DestinationUserInfo)
	if got["name"] != "Synthetic User" || got["birthdate"] != "1990-01-01" {
		t.Fatalf("profile scope must release mapped profile claims, got %v", got)
	}
	if len(BuildClaims(sub, c, []string{"openid", "profile", "email"}, client.DestinationIDToken)) != 0 {
		t.Fatal("standard claims must not reach the ID token unless the client opts in")
	}
	if len(BuildClaims(sub, c, []string{"openid", "profile", "email"}, client.DestinationAccessToken)) != 0 {
		t.Fatal("standard claims must not reach the access token unless the client opts in")
	}

	c.Settings.StandardClaimsInIDToken = true
	c.Settings.StandardClaimsInAccessToken = true
	if BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationIDToken)["email"] != "user@example.test" {
		t.Fatal("opted-in ID token must carry standard claims")
	}
	if BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationAccessToken)["email"] != "user@example.test" {
		t.Fatal("opted-in JWT access token must carry standard claims")
	}
	c.Settings.AccessTokenFormat = client.AccessTokenFormatOpaque
	if len(BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationAccessToken)) != 0 {
		t.Fatal("opaque access tokens never carry claims")
	}
}

func TestBuildClaimsRejectsSensitiveIncompatibleAndUndeclaredSources(t *testing.T) {
	// name -> sensitive attribute, email -> non-email type, nickname -> undeclared attribute.
	sub := claimTestSubject(map[string]string{"name": "tax_id", "email": "full_name", "nickname": "role"})
	got := BuildClaims(sub, client.Client{}, []string{"openid", "profile", "email"}, client.DestinationUserInfo)
	if len(got) != 0 {
		t.Fatalf("sensitive, type-incompatible and undeclared sources must be ignored, got %v", got)
	}

	c := client.Client{Settings: client.Settings{ClaimMappings: []client.ClaimMapping{
		{SourceAttribute: "tax_id", TargetClaim: "tax", RequiredScope: "openid", Destinations: []string{client.DestinationUserInfo}},
		{SourceAttribute: "role", TargetClaim: "role_claim", RequiredScope: "openid", Destinations: []string{client.DestinationUserInfo}},
		{SourceAttribute: "department", TargetClaim: "sub", RequiredScope: "openid", Destinations: []string{client.DestinationUserInfo}},
	}}}
	if got := BuildClaims(sub, c, []string{"openid"}, client.DestinationUserInfo); len(got) != 0 {
		t.Fatalf("sensitive/undeclared sources and reserved targets must be ignored, got %v", got)
	}
}

func TestBuildClaimsCustomMappingsRespectDestinationsAndScope(t *testing.T) {
	sub := claimTestSubject(map[string]string{})
	c := client.Client{Settings: client.Settings{ClaimMappings: []client.ClaimMapping{
		{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org", Destinations: []string{client.DestinationAccessToken}},
		{SourceAttribute: "department", TargetClaim: "team", RequiredScope: "org"}, // legacy: ID token + UserInfo
	}}}

	if got := BuildClaims(sub, c, []string{"openid"}, client.DestinationAccessToken); len(got) != 0 {
		t.Fatalf("mappings require their scope, got %v", got)
	}
	at := BuildClaims(sub, c, []string{"openid", "org"}, client.DestinationAccessToken)
	if at["dept"] != "engineering" || at["team"] != nil {
		t.Fatalf("access token must carry only mappings targeting it, got %v", at)
	}
	ui := BuildClaims(sub, c, []string{"openid", "org"}, client.DestinationUserInfo)
	if ui["team"] != "engineering" || ui["dept"] != nil {
		t.Fatalf("userinfo must carry only mappings targeting it, got %v", ui)
	}
	id := BuildClaims(sub, c, []string{"openid", "org"}, client.DestinationIDToken)
	if id["team"] != "engineering" {
		t.Fatalf("legacy mappings keep reaching the ID token, got %v", id)
	}
}

func TestBuildClaimsLegacyRealmMappingAndMissingSchema(t *testing.T) {
	sub := claimTestSubject(nil) // nil keeps same-name mapping
	got := BuildClaims(sub, client.Client{}, []string{"openid", "email", "profile"}, client.DestinationUserInfo)
	if got["email"] != "user@example.test" || got["name"] != nil {
		t.Fatalf("legacy mapping must release same-name attributes only, got %v", got)
	}
	sub.Schema = nil
	if got := BuildClaims(sub, client.Client{}, []string{"openid", "email"}, client.DestinationUserInfo); len(got) != 0 {
		t.Fatalf("without a published schema nothing is released, got %v", got)
	}
}

func TestBuildClaimsReleasesEmailVerifiedWithEmail(t *testing.T) {
	sub := claimTestSubject(map[string]string{"email": "email"})
	sub.Realm.RecoveryEmailAttribute = "email"
	c := client.Client{}

	got := BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationUserInfo)
	if got["email_verified"] != false {
		t.Fatalf("unverified user must carry email_verified=false, got %v", got)
	}
	sub.EmailVerified = true
	if got := BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationUserInfo); got["email_verified"] != true {
		t.Fatalf("verified user must carry email_verified=true, got %v", got)
	}
	if got := BuildClaims(sub, c, []string{"openid", "profile"}, client.DestinationUserInfo); got["email_verified"] != nil {
		t.Fatalf("email_verified requires the email scope, got %v", got)
	}
	sub.Realm.RecoveryEmailAttribute = "other_email"
	if got := BuildClaims(sub, c, []string{"openid", "email"}, client.DestinationUserInfo); got["email_verified"] != false {
		t.Fatalf("an address other than the verified one is never reported verified, got %v", got)
	}
}
