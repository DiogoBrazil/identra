package identity

import (
	"errors"
	"strings"
	"testing"
	"uuid"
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
		attrID := uuid.NewV7()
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

func TestAvatarAttributeRules(t *testing.T) {
	baseEmail := AttributeDefinition{
		Name:            "email",
		Label:           "E-mail",
		Type:            TypeEmail,
		Required:        true,
		Unique:          true,
		LoginIdentifier: true,
		VisibleToUser:   true,
	}

	valid := SchemaDefinition{
		Attributes: []AttributeDefinition{
			baseEmail,
			{
				Name:           "avatar",
				Label:          "Foto de perfil",
				Type:           TypeAvatar,
				Required:       false,
				VisibleToUser:  true,
				EditableByUser: true,
			},
		},
	}
	compiled, err := PrepareAndCompile(valid)
	if err != nil {
		t.Fatalf("PrepareAndCompile valid avatar schema: %v", err)
	}
	if err := CheckIdentityRules(compiled.Definition); err != nil {
		t.Fatalf("CheckIdentityRules valid avatar schema: %v", err)
	}
	attr, ok := compiled.Definition.AvatarAttribute()
	if !ok || attr.Name != "avatar" {
		t.Fatalf("AvatarAttribute() = (%+v, %v), want avatar", attr, ok)
	}

	// Users without avatar data validate cleanly (optional).
	if _, err := compiled.ValidateAttributes(map[string]any{"email": "ana@example.com"}); err != nil {
		t.Fatalf("ValidateAttributes without avatar failed: %v", err)
	}
	// Arbitrary JSON payloads under the avatar attribute name are rejected (bytes stay out of JSONB).
	if _, err := compiled.ValidateAttributes(map[string]any{"email": "ana@example.com", "avatar": "data:image/png;base64,..."}); !errors.Is(err, ErrInvalidUserAttributes) {
		t.Fatalf("expected avatar JSONB value to be rejected, got %v", err)
	}
	// Avatar can never be a standard or custom OIDC claim source.
	if _, err := compiled.Definition.ClaimSource("avatar", nil); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("expected ErrInvalidClaimSource for avatar, got %v", err)
	}
	if _, err := compiled.Definition.CustomClaimSource("avatar", "email"); !errors.Is(err, ErrInvalidClaimSource) {
		t.Fatalf("expected ErrInvalidClaimSource for custom avatar claim, got %v", err)
	}

	// Required, unique, searchable, verification_required, login_identifier are all forbidden on avatar.
	for name, mut := range map[string]func(*AttributeDefinition){
		"required":              func(a *AttributeDefinition) { a.Required = true },
		"unique":                func(a *AttributeDefinition) { a.Unique = true },
		"searchable":            func(a *AttributeDefinition) { a.Searchable = true },
		"verification_required": func(a *AttributeDefinition) { a.VerificationRequired = true },
		"login_identifier":      func(a *AttributeDefinition) { a.LoginIdentifier = true; a.Unique = true },
	} {
		t.Run("forbids_"+name, func(t *testing.T) {
			a := AttributeDefinition{Name: "avatar", Label: "Foto", Type: TypeAvatar, VisibleToUser: true}
			mut(&a)
			if _, err := PrepareAndCompile(SchemaDefinition{Attributes: []AttributeDefinition{baseEmail, a}}); !errors.Is(err, ErrInvalidSchemaDefinition) {
				t.Fatalf("expected ErrInvalidSchemaDefinition for %s, got %v", name, err)
			}
		})
	}

	// At most one avatar attribute per realm.
	dup := SchemaDefinition{
		Attributes: []AttributeDefinition{
			baseEmail,
			{Name: "avatar", Label: "Foto 1", Type: TypeAvatar, VisibleToUser: true},
			{Name: "photo", Label: "Foto 2", Type: TypeAvatar, VisibleToUser: true},
		},
	}
	if err := CheckIdentityRules(dup); !errors.Is(err, ErrInvalidSchemaDefinition) {
		t.Fatalf("expected ErrInvalidSchemaDefinition for duplicate avatar attributes, got %v", err)
	}

	// Internal column names avatar_sha256 and avatar_public_token are reserved for new attributes.
	for _, reservedName := range []string{"avatar_sha256", "avatar_public_token"} {
		reserved := SchemaDefinition{
			Attributes: []AttributeDefinition{
				baseEmail,
				{Name: reservedName, Label: "Reserved", Type: TypeString},
			},
		}
		if err := CheckNewAttributeNames(nil, reserved); !errors.Is(err, ErrReservedAttributeName) {
			t.Fatalf("expected ErrReservedAttributeName for %s, got %v", reservedName, err)
		}
	}

	// public_url is allowed on avatar attributes and rejected on every other type.
	withPublic := SchemaDefinition{
		Attributes: []AttributeDefinition{
			baseEmail,
			{Name: "avatar", Label: "Foto", Type: TypeAvatar, VisibleToUser: true, PublicURL: true},
		},
	}
	compiledPub, err := PrepareAndCompile(withPublic)
	if err != nil {
		t.Fatalf("PrepareAndCompile avatar with public_url=true: %v", err)
	}
	if a, ok := compiledPub.Definition.AvatarAttribute(); !ok || !a.PublicURL {
		t.Fatalf("expected AvatarAttribute().PublicURL == true, got (%+v, %v)", a, ok)
	}
	invalidPublic := SchemaDefinition{
		Attributes: []AttributeDefinition{
			baseEmail,
			{Name: "bio", Label: "Bio", Type: TypeString, PublicURL: true},
		},
	}
	if _, err := PrepareAndCompile(invalidPublic); !errors.Is(err, ErrInvalidSchemaDefinition) {
		t.Fatalf("expected ErrInvalidSchemaDefinition for public_url on string attribute, got %v", err)
	}
}

func TestValidateAttributesStructuredErrors(t *testing.T) {
	minLen := 3
	maxLen := 10
	minVal := 18.0
	maxVal := 120.0
	def := SchemaDefinition{
		Attributes: []AttributeDefinition{
			{Name: "email", Label: "E-mail", Type: TypeEmail, Required: true, Unique: true, LoginIdentifier: true},
			{Name: "phone", Label: "Telefone", Type: TypePhone, Unique: true},
			{Name: "cpf", Label: "CPF", Type: TypeCPF, Unique: true},
			{Name: "cnpj", Label: "CNPJ", Type: TypeCNPJ, Unique: true},
			{Name: "nickname", Label: "Apelido", Type: TypeString, Validation: AttributeValidation{MinLength: &minLen, MaxLength: &maxLen, Pattern: "^[a-z]+$"}},
			{Name: "age", Label: "Idade", Type: TypeInteger, Validation: AttributeValidation{Min: &minVal, Max: &maxVal}},
			{Name: "tier", Label: "Plano", Type: TypeEnum, Validation: AttributeValidation{EnumOptions: []string{"basic", "pro"}}},
		},
	}
	compiled, err := PrepareAndCompile(def)
	if err != nil {
		t.Fatalf("PrepareAndCompile: %v", err)
	}

	cases := []struct {
		name      string
		attrs     map[string]any
		wantAttr  string
		wantLabel string
		wantCode  AttributeValidationCode
		wantLimit string
	}{
		{"missing required", map[string]any{}, "email", "E-mail", ValidationRequired, ""},
		{"invalid email", map[string]any{"email": "not-an-email"}, "email", "E-mail", ValidationInvalidEmail, ""},
		{"invalid phone", map[string]any{"email": "a@b.com", "phone": "11999998888"}, "phone", "Telefone", ValidationInvalidPhone, ""},
		{"invalid cpf", map[string]any{"email": "a@b.com", "cpf": "111.111.111-11"}, "cpf", "CPF", ValidationInvalidCPF, ""},
		{"invalid cnpj", map[string]any{"email": "a@b.com", "cnpj": "11.111.111/1111-11"}, "cnpj", "CNPJ", ValidationInvalidCNPJ, ""},
		{"min length", map[string]any{"email": "a@b.com", "nickname": "ab"}, "nickname", "Apelido", ValidationMinLength, "3"},
		{"max length", map[string]any{"email": "a@b.com", "nickname": "abcdefghijk"}, "nickname", "Apelido", ValidationMaxLength, "10"},
		{"pattern mismatch", map[string]any{"email": "a@b.com", "nickname": "abc123"}, "nickname", "Apelido", ValidationPattern, ""},
		{"min value", map[string]any{"email": "a@b.com", "age": 12}, "age", "Idade", ValidationMinValue, "18"},
		{"max value", map[string]any{"email": "a@b.com", "age": 150}, "age", "Idade", ValidationMaxValue, "120"},
		{"invalid enum", map[string]any{"email": "a@b.com", "tier": "enterprise"}, "tier", "Plano", ValidationInvalidEnum, ""},
		{"unknown attribute", map[string]any{"email": "a@b.com", "bogus": "x"}, "bogus", "", ValidationUnknownAttr, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := compiled.ValidateAttributes(tc.attrs)
			if !errors.Is(err, ErrInvalidUserAttributes) {
				t.Fatalf("expected ErrInvalidUserAttributes, got %v", err)
			}
			var ve *AttributeValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *AttributeValidationError, got %T (%v)", err, err)
			}
			if ve.AttributeName != tc.wantAttr || ve.AttributeLabel != tc.wantLabel || ve.Code != tc.wantCode || ve.Limit != tc.wantLimit {
				t.Fatalf("got (%q, %q, %q, %q), want (%q, %q, %q, %q)",
					ve.AttributeName, ve.AttributeLabel, ve.Code, ve.Limit,
					tc.wantAttr, tc.wantLabel, tc.wantCode, tc.wantLimit)
			}
		})
	}
}
