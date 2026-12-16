package authhttp

import (
	"testing"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// TestChangesSensitiveIdentity verifies the step-up gate (V-2): only a real change to a login
// identifier or the recovery-e-mail attribute requires reauthentication; ordinary edits do not.
func TestChangesSensitiveIdentity(t *testing.T) {
	def := identityentity.SchemaDefinition{
		Attributes: []identityentity.AttributeDefinition{
			{Name: "email", LoginIdentifier: true},
			{Name: "recovery_email"},
			{Name: "department"},
		},
	}
	rl := realmentity.Realm{}
	rl.Settings.RecoveryEmailAttribute = "recovery_email"
	user := identityentity.User{Attributes: map[string]any{
		"email":          "carol@example.com",
		"recovery_email": "carol.alt@example.com",
		"department":     "eng",
	}}

	cases := []struct {
		name  string
		patch map[string]any
		want  bool
	}{
		{"no changes", map[string]any{"email": "carol@example.com", "department": "eng"}, false},
		{"only non-sensitive changed", map[string]any{"department": "sales"}, false},
		{"login identifier changed", map[string]any{"email": "evil@attacker.test"}, true},
		{"recovery e-mail changed", map[string]any{"recovery_email": "evil@attacker.test"}, true},
		{"login identifier same but different case/space", map[string]any{"email": " Carol@Example.com "}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := changesSensitiveIdentity(rl, def, user, tc.patch); got != tc.want {
				t.Fatalf("changesSensitiveIdentity = %v, want %v", got, tc.want)
			}
		})
	}
}
