package identity

import (
	"errors"
	"testing"
)

func TestReservedProtectedAttributeNamesRejected(t *testing.T) {
	for _, reserved := range []string{
		"email_verified", "email_verified_at", "phone_number_verified", "pending_email",
		"mfa_enabled", "totp_pending_secret", "is_admin", "permissions", "privileges", "authorities", "scopes",
	} {
		_, err := PrepareAndCompile(SchemaDefinition{
			Attributes: []AttributeDefinition{
				{Name: "email", Label: "E-mail", Type: TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
				{Name: reserved, Label: "Forbidden", Type: TypeString},
			},
		})
		if !errors.Is(err, ErrReservedAttributeName) {
			t.Errorf("attribute %q: expected ErrReservedAttributeName, got %v", reserved, err)
		}
	}
}

func TestCustomClaimSourceRejectsUserEditableAttributes(t *testing.T) {
	def := SchemaDefinition{
		Attributes: []AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: TypeEmail, EditableByUser: true, VisibleToUser: true},
			{Name: "groups", Label: "Groups", Type: TypeString, EditableByUser: true, VisibleToUser: true},
			{Name: "department", Label: "Dept", Type: TypeString, EditableByUser: false, VisibleToUser: true},
		},
	}

	// Standard OIDC claims may still read user-editable profile/email attributes.
	if _, err := def.ClaimSource("email", []string{"email"}); err != nil {
		t.Fatalf("ClaimSource(email) should allow standard OIDC email claim: %v", err)
	}
	// Custom claim mappings must reject EditableByUser=true attributes (prevents privilege escalation F-01).
	if _, err := def.CustomClaimSource("groups"); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("CustomClaimSource(groups) with EditableByUser=true must fail with ErrInvalidClaimSource, got %v", err)
	}
	// Admin-managed attributes remain allowed in custom claim mappings.
	if _, err := def.CustomClaimSource("department"); err != nil {
		t.Fatalf("CustomClaimSource(department) should succeed: %v", err)
	}
}
