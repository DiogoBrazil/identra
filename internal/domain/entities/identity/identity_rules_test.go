package identity

import (
	"errors"
	"strings"
	"testing"
	"uuid"
)

func TestNormalizeCNPJ(t *testing.T) {
	for raw, want := range map[string]string{
		"12.ABC.345/01DE-35":  "12ABC34501DE35", // Receita Federal's example
		" 12.abc.345/01de-35": "12ABC34501DE35",
		"11.222.333/0001-81":  "11222333000181",
		"00000000E08G12":      "00000000E08G12",
	} {
		if got, err := NormalizeCNPJ(raw); err != nil || got != want {
			t.Errorf("NormalizeCNPJ(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"", "12ABC34501DE36", "12ABC34501DE53", "11222333000182", "00000000000000", "11111111111111",
		"1122233300018", "112223330001811", "12ABC34501DEA5", "12ÁBC34501DE35", "12_ABC34501DE35",
	} {
		if got, err := NormalizeCNPJ(raw); !errors.Is(err, ErrInvalidCNPJ) {
			t.Errorf("NormalizeCNPJ(%q) = %q, %v; want ErrInvalidCNPJ", raw, got, err)
		}
	}
}

func TestIdentityRules(t *testing.T) {
	login := AttributeDefinition{Name: "username", Label: "U", Type: TypeString, Unique: true, LoginIdentifier: true}
	attr := func(name string, typ AttributeType, unique bool) AttributeDefinition {
		a := AttributeDefinition{Name: name, Label: name, Type: typ, Unique: unique}
		switch typ {
		case TypeEnum:
			a.Validation.EnumOptions = []string{"a"}
		case TypeArray:
			a.Validation.ArrayItemType = "string"
		}
		return a
	}
	check := func(attrs ...AttributeDefinition) error {
		compiled, err := PrepareAndCompile(NormalizeIdentityAttributes(SchemaDefinition{Attributes: attrs}))
		if err != nil {
			return err
		}
		return CheckIdentityRules(compiled.Definition)
	}

	if err := check(login, attr("email", TypeEmail, false), attr("phone", TypePhone, false), attr("cpf", TypeCPF, false), attr("cnpj", TypeCNPJ, false)); err != nil {
		t.Fatalf("one of each type: %v", err)
	}
	for _, typ := range []AttributeType{TypeEmail, TypePhone, TypeCPF, TypeCNPJ} {
		err := check(login, attr("first", typ, true), attr("second", typ, true))
		if !errors.Is(err, ErrInvalidSchemaDefinition) || !strings.Contains(err.Error(), `"first" and "second"`) {
			t.Errorf("two %s: %v", typ, err)
		}
		if err := CheckIdentityRules(SchemaDefinition{Attributes: []AttributeDefinition{login, attr("value", typ, false)}}); !errors.Is(err, ErrInvalidSchemaDefinition) {
			t.Errorf("%s not unique: %v", typ, err)
		}
	}
	second := attr("code", TypeString, true)
	second.LoginIdentifier = true
	if err := check(login, second); err == nil || !strings.Contains(err.Error(), `"username" and "code"`) {
		t.Errorf("two logins: %v", err)
	}
	for _, typ := range []AttributeType{TypeString, TypeInteger, TypeDate, TypeDateTime} {
		if err := check(login, attr("value", typ, true), attr("other", typ, false)); err != nil {
			t.Errorf("unique %s: %v", typ, err)
		}
	}
	for _, typ := range []AttributeType{TypeDecimal, TypeBoolean, TypeEnum, TypeArray} {
		if err := check(login, attr("value", typ, true)); err == nil || !strings.Contains(err.Error(), "cannot be unique") {
			t.Errorf("unique %s must be refused: %v", typ, err)
		}
	}

	// A schema published before the rules still loads, with its own uniqueness untouched.
	legacy := SchemaDefinition{Attributes: []AttributeDefinition{login, second, attr("mail_a", TypeEmail, false), attr("mail_b", TypeEmail, false)}}
	if compiled, err := PrepareAndCompile(legacy); err != nil || compiled.Definition.Attributes[2].Unique {
		t.Errorf("legacy schema: %v", err)
	}
}

// The same value must index the same way when the user is saved and when a publication reads it back.
func TestIndexValueIsCanonical(t *testing.T) {
	hash := func(uuid.UUID, uuid.UUID, string) (string, error) { return "hashed", nil }
	for _, tc := range []struct {
		typ  AttributeType
		vals []any
		want string
	}{
		{TypeInteger, []any{int64(1234567), float64(1234567), 1234567}, "1234567"},
		{TypeDate, []any{"2026-12-17"}, "2026-12-17"},
		{TypeDateTime, []any{"2026-12-17T10:00:00-03:00", "2026-12-17T13:00:00Z", "2026-12-17T13:00:00.000Z"}, "2026-12-17T13:00:00Z"},
		{TypeCNPJ, []any{"12.ABC.345/01DE-35", "12abc34501de35"}, "12ABC34501DE35"},
		{TypeCPF, []any{"529.982.247-25"}, "52998224725"},
	} {
		for _, v := range tc.vals {
			got, err := IndexValue(uuid.Nil(), AttributeDefinition{Name: "x", Type: tc.typ, Unique: true}, v, hash)
			if err != nil || got != tc.want {
				t.Errorf("%s %v = %q, %v; want %q", tc.typ, v, got, err, tc.want)
			}
		}
	}
	for typ, v := range map[AttributeType]any{TypeInteger: "12", TypeDate: "17/12/2026", TypeCPF: float64(1), TypeBoolean: true} {
		if got, err := IndexValue(uuid.Nil(), AttributeDefinition{Name: "x", Type: typ, Unique: true}, v, hash); err == nil {
			t.Errorf("%s %v indexed as %q", typ, v, got)
		}
	}
}
