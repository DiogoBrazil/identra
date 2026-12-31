package identity

import (
	"errors"
	"testing"
	"uuid"
)

func schemaWith(name string) SchemaDefinition {
	return SchemaDefinition{Attributes: []AttributeDefinition{
		{ID: uuid.NewV7(), Name: "email", Label: "E-mail", Type: TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
		{ID: uuid.NewV7(), Name: name, Label: "Extra", Type: TypeString},
	}}
}

func TestNewProtectedAttributeNamesRejected(t *testing.T) {
	for _, reserved := range []string{
		"email_verified", "email_verified_at", "phone_number_verified", "pending_email",
		"mfa_enabled", "totp_pending_secret", "is_admin", "permissions", "privileges", "authorities", "scopes",
	} {
		def := schemaWith(reserved)
		if err := CheckNewAttributeNames(nil, def); !errors.Is(err, ErrReservedAttributeName) {
			t.Errorf("new attribute %q: expected ErrReservedAttributeName, got %v", reserved, err)
		}
		// A schema published before the name became reserved still loads and can be republished.
		if _, err := PrepareAndCompile(def); err != nil {
			t.Errorf("published attribute %q must keep compiling: %v", reserved, err)
		}
		if err := CheckNewAttributeNames(&def, def); err != nil {
			t.Errorf("published attribute %q must stay publishable: %v", reserved, err)
		}
		// Reusing the name for another attribute is a new attribute.
		if err := CheckNewAttributeNames(&def, schemaWith(reserved)); !errors.Is(err, ErrReservedAttributeName) {
			t.Errorf("recreated attribute %q: expected ErrReservedAttributeName, got %v", reserved, err)
		}
	}
	if _, err := PrepareAndCompile(schemaWith("roles")); !errors.Is(err, ErrReservedAttributeName) {
		t.Errorf("names reserved from the start must never compile, got %v", err)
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
	if _, err := def.CustomClaimSource("groups", "email"); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("CustomClaimSource(groups) with EditableByUser=true must fail with ErrInvalidClaimSource, got %v", err)
	}
	// Admin-managed attributes remain allowed in custom claim mappings.
	if _, err := def.CustomClaimSource("department", "email"); err != nil {
		t.Fatalf("CustomClaimSource(department) should succeed: %v", err)
	}
	// The realm's e-mail attribute only changes through verification, so it may feed a custom claim.
	if _, err := def.CustomClaimSource("email", "email"); err != nil {
		t.Fatalf("the verified e-mail attribute should be allowed: %v", err)
	}
	if _, err := def.CustomClaimSource("email", ""); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("an editable e-mail the realm does not verify must be refused, got %v", err)
	}
	if _, err := def.CustomClaimSource("groups", "groups"); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("only an e-mail attribute can be exempt, got %v", err)
	}
}
