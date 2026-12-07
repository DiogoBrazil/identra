package identity

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestSchemaCompilationLimitsAndValidation(t *testing.T) {
	t.Run("rejects reserved OIDC and internal attribute names", func(t *testing.T) {
		for _, reserved := range []string{"sub", "iss", "aud", "password_hash", "is_global_admin"} {
			_, err := PrepareAndCompile(SchemaDefinition{
				Attributes: []AttributeDefinition{
					{Name: reserved, Label: "Bad", Type: TypeString},
				},
			})
			if !errors.Is(err, ErrReservedAttributeName) {
				t.Errorf("expected ErrReservedAttributeName for %q, got %v", reserved, err)
			}
		}
	})

	t.Run("rejects exceeding max attributes", func(t *testing.T) {
		attrs := make([]AttributeDefinition, MaxAttributesPerRealm+1)
		for i := range attrs {
			attrs[i] = AttributeDefinition{
				Name:  "attr_" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
				Label: "Attr",
				Type:  TypeString,
			}
		}
		if _, err := PrepareAndCompile(SchemaDefinition{Attributes: attrs}); !errors.Is(err, ErrInvalidSchemaDefinition) {
			t.Fatalf("expected ErrInvalidSchemaDefinition for >50 attributes, got %v", err)
		}
	})

	t.Run("rejects nested objects in arrays", func(t *testing.T) {
		_, err := PrepareAndCompile(SchemaDefinition{
			Attributes: []AttributeDefinition{
				{
					Name: "tags", Label: "Tags", Type: TypeArray,
					Validation: AttributeValidation{ArrayItemType: TypeArray},
				},
			},
		})
		if !errors.Is(err, ErrInvalidSchemaDefinition) {
			t.Fatalf("expected error for nested array item type, got %v", err)
		}
	})

	t.Run("rejects additionalProperties and oversized JSONB", func(t *testing.T) {
		compiled, err := PrepareAndCompile(SchemaDefinition{
			Attributes: []AttributeDefinition{
				{Name: "name", Label: "Name", Type: TypeString, Required: true},
				{Name: "email", Label: "Email", Type: TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
				{Name: "bio", Label: "Bio", Type: TypeString},
			},
		})
		if err != nil {
			t.Fatalf("PrepareAndCompile: %v", err)
		}

		// Valid document
		if _, err := compiled.ValidateAttributes(map[string]any{
			"name":  "João Silva",
			"email": "joao@example.com",
		}); err != nil {
			t.Fatalf("expected valid attributes, got %v", err)
		}

		// Mass assignment / additionalProperties: false
		if _, err := compiled.ValidateAttributes(map[string]any{
			"name":        "João",
			"email":       "joao@example.com",
			"admin_level": 99,
		}); !errors.Is(err, ErrInvalidUserAttributes) {
			t.Fatalf("expected rejection of unknown attribute, got %v", err)
		}

		// Oversized JSONB (> 32 KiB)
		if _, err := compiled.ValidateAttributes(map[string]any{
			"name":  "João",
			"email": "joao@example.com",
			"bio":   strings.Repeat("x", MaxAttributesJSONBytes),
		}); !errors.Is(err, ErrProfileTooLarge) {
			t.Fatalf("expected ErrProfileTooLarge, got %v", err)
		}
	})

	t.Run("validates schema transitions and blocks type changes", func(t *testing.T) {
		attrID := uuid.New()
		prev := SchemaDefinition{
			Attributes: []AttributeDefinition{
				{ID: attrID, Name: "registration", Label: "Registration", Type: TypeString},
			},
		}
		badNext := SchemaDefinition{
			Attributes: []AttributeDefinition{
				{ID: attrID, Name: "registration", Label: "Registration", Type: TypeInteger},
			},
		}
		if _, err := ValidateSchemaTransition(prev, badNext); !errors.Is(err, ErrIncompatibleSchemaChange) {
			t.Fatalf("expected ErrIncompatibleSchemaChange, got %v", err)
		}

		goodNext := SchemaDefinition{
			Attributes: []AttributeDefinition{
				{ID: attrID, Name: "registration", Label: "Registration", Type: TypeString, Unique: true, LoginIdentifier: true},
			},
		}
		report, err := ValidateSchemaTransition(prev, goodNext)
		if err != nil {
			t.Fatalf("ValidateSchemaTransition: %v", err)
		}
		if len(report.NewlyUniqueIDs) != 1 || len(report.NewlyLoginIdentifierIDs) != 1 {
			t.Fatalf("unexpected impact report: %+v", report)
		}
	})
}

func TestSchemaRequiresLoginIdentifierBlocksRenameAndRegistrationVisibility(t *testing.T) {
	hide := false
	def := SchemaDefinition{Attributes: []AttributeDefinition{
		{Name: "email", Label: "E-mail", Type: TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
		{Name: "nickname", Label: "Apelido", Type: TypeString, ShowOnRegistration: &hide},
		{Name: "tax_id", Label: "CPF", Type: TypeCPF, Sensitive: true},
	}}
	compiled, err := PrepareAndCompile(def)
	if err != nil {
		t.Fatalf("PrepareAndCompile: %v", err)
	}

	noLogin := SchemaDefinition{Attributes: []AttributeDefinition{{Name: "nickname", Label: "Apelido", Type: TypeString}}}
	if _, err := PrepareAndCompile(noLogin); !errors.Is(err, ErrInvalidSchemaDefinition) {
		t.Fatalf("a schema without login identifier must be rejected, got %v", err)
	}

	byName := map[string]AttributeDefinition{}
	for _, a := range compiled.Definition.Attributes {
		byName[a.Name] = a
	}
	if !byName["email"].OnRegistration() || byName["nickname"].OnRegistration() || !byName["tax_id"].OnRegistration() {
		t.Fatal("unexpected registration visibility")
	}
	requiredHidden := byName["email"]
	requiredHidden.ShowOnRegistration = &hide
	if !requiredHidden.OnRegistration() {
		t.Fatal("required attributes must always be shown on registration")
	}

	renamed := SchemaDefinition{Attributes: append([]AttributeDefinition(nil), compiled.Definition.Attributes...)}
	renamed.Attributes[1].Name = "alias"
	if _, err := ValidateSchemaTransition(compiled.Definition, renamed); !errors.Is(err, ErrIncompatibleSchemaChange) {
		t.Fatalf("renaming a published attribute must be rejected, got %v", err)
	}

	if _, err := compiled.Definition.ClaimSource("tax_id", nil); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("sensitive attributes must never be claim sources, got %v", err)
	}
	if _, err := compiled.Definition.ClaimSource("nickname", []string{string(TypeEmail)}); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("type mismatches must be rejected, got %v", err)
	}
	if _, err := compiled.Definition.ClaimSource("missing", nil); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("unknown attributes must be rejected, got %v", err)
	}
	if _, err := compiled.Definition.ClaimSource("email", []string{string(TypeEmail)}); err != nil {
		t.Fatalf("email must be a valid email claim source: %v", err)
	}
}
