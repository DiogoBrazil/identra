package realm

import (
	"errors"
	"testing"
)

func TestValidateSlug(t *testing.T) {
	valid := []string{"acme", "company-a", "realm01", "obsystem-prod"}
	for _, s := range valid {
		if err := ValidateSlug(s); err != nil {
			t.Errorf("expected slug %q valid, got %v", s, err)
		}
	}

	invalid := []string{"", "a", "ab", "Acme", "-bad", "bad-", "bad--slug", "admin", "api", "healthz", ".well-known", "a/b"}
	for _, s := range invalid {
		if err := ValidateSlug(s); err == nil {
			t.Errorf("expected slug %q invalid", s)
		}
	}
}

func TestValidateThemeRejectsInvalidHexAndLocale(t *testing.T) {
	okTheme := Theme{PrimaryColor: "#1A2B3C", BackgroundColor: "#FFFFFF", DefaultLocale: "pt-BR"}
	if err := okTheme.Validate(); err != nil {
		t.Fatalf("expected valid theme, got %v", err)
	}
	if err := (Theme{DefaultLocale: "fr"}).Validate(); !errors.Is(err, ErrInvalidTheme) {
		t.Fatalf("expected ErrInvalidTheme for unsupported locale, got %v", err)
	}

	badColor := Theme{PrimaryColor: "red"}
	if err := badColor.Validate(); !errors.Is(err, ErrInvalidTheme) {
		t.Fatalf("expected ErrInvalidTheme for non-hex color, got %v", err)
	}
}
