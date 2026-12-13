package authhttp

import (
	"testing"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

func TestDeriveAccountIdentityMultibyteSingleRuneName(t *testing.T) {
	def := identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "name", Type: identityentity.TypeString},
	}}
	u := identityentity.User{Attributes: map[string]any{"name": "É"}}

	display, _, initials := deriveAccountIdentity(def, u)
	if display != "É" || initials != "ID" {
		t.Fatalf("got display=%q initials=%q, want %q and %q", display, initials, "É", "ID")
	}
}
