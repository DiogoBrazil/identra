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
