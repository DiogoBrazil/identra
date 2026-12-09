package realm

import (
	"encoding/base64"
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

func TestValidateThemeRejectsSVGAndInvalidHex(t *testing.T) {
	pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00}
	okTheme := Theme{
		PrimaryColor:    "#1A2B3C",
		BackgroundColor: "#FFFFFF",
		DefaultLocale:   "pt-BR",
		LogoMIME:        "image/png",
		LogoBase64:      base64.StdEncoding.EncodeToString(pngBytes),
	}
	if err := okTheme.Validate(); err != nil {
		t.Fatalf("expected valid PNG theme, got %v", err)
	}

	svgTheme := Theme{
		LogoMIME:   "image/svg+xml",
		LogoBase64: base64.StdEncoding.EncodeToString([]byte(`<svg onload="alert(1)"/>`)),
	}
	if err := svgTheme.Validate(); !errors.Is(err, ErrInvalidLogo) {
		t.Fatalf("expected ErrInvalidLogo for SVG, got %v", err)
	}

	spoofedPNG := Theme{
		LogoMIME:   "image/png",
		LogoBase64: base64.StdEncoding.EncodeToString([]byte(`<script>alert(1)</script>`)),
	}
	if err := spoofedPNG.Validate(); !errors.Is(err, ErrInvalidLogo) {
		t.Fatalf("expected ErrInvalidLogo for spoofed PNG magic bytes, got %v", err)
	}

	badColor := Theme{PrimaryColor: "red"}
	if err := badColor.Validate(); !errors.Is(err, ErrInvalidTheme) {
		t.Fatalf("expected ErrInvalidTheme for non-hex color, got %v", err)
	}
}
