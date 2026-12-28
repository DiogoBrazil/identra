package realm

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of the sign-in page branding.
const (
	// MaxSubtitleRunes is the longest subtitle shown under the realm name.
	MaxSubtitleRunes = 60
	// MaxLogoUploadBytes caps an uploaded logo before it is decoded.
	MaxLogoUploadBytes = 512 * 1024
	// MaxLogoStoredBytes caps the re-encoded PNG kept for the realm.
	MaxLogoStoredBytes = 1024 * 1024
	// MinLogoSide and MaxLogoSide bound each side of a logo, in pixels.
	MinLogoSide = 32
	MaxLogoSide = 1024
	// LogoContentType is the format every sanitized logo is stored and served in.
	LogoContentType = "image/png"
)

var (
	ErrInvalidSubtitle       = errors.New("invalid realm subtitle")
	ErrInvalidLogo           = errors.New("invalid realm logo")
	ErrLogoTooLarge          = errors.New("realm logo is too large")
	ErrUnsupportedLogoFormat = errors.New("unsupported realm logo format: use PNG, JPEG or WebP")
	ErrLogoNotFound          = errors.New("realm has no custom logo")
)

// LogoRef identifies the realm's stored logo without its bytes. SHA256 (hex) changes with every
// new image, so it also versions the public logo URL.
type LogoRef struct {
	SHA256 string `json:"sha256"`
	URL    string `json:"url,omitempty"`
}

// LogoPublicURL returns the versioned public URL for a realm logo under issuer,
// or an empty string when issuer or sha256 is empty.
func LogoPublicURL(issuer, sha256 string) string {
	issuer = strings.TrimRight(issuer, "/")
	if issuer == "" || sha256 == "" {
		return ""
	}
	return issuer + "/static/logo?v=" + sha256
}

// Logo is a sanitized realm logo: decoded, size-checked and re-encoded, so its bytes are a
// plain image whatever was uploaded.
type Logo struct {
	ContentType string
	Data        []byte
	SHA256      string
	Width       int
	Height      int
}

// NormalizeSubtitle trims the subtitle and collapses inner whitespace, then rejects control and
// bidirectional override characters and anything longer than MaxSubtitleRunes. An empty result
// means the realm shows no subtitle.
func NormalizeSubtitle(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmtError(ErrInvalidSubtitle, "subtitle must be valid UTF-8 text")
	}
	normalized := strings.Join(strings.FieldsFunc(raw, unicode.IsSpace), " ")
	for _, r := range normalized {
		if unicode.IsControl(r) || isBidiControl(r) {
			return "", fmtError(ErrInvalidSubtitle, "subtitle must be plain text without control characters")
		}
	}
	if utf8.RuneCountInString(normalized) > MaxSubtitleRunes {
		return "", fmtError(ErrInvalidSubtitle, "subtitle must have at most 60 characters")
	}
	return normalized, nil
}

// isBidiControl reports the embedding, override and isolate characters that can visually
// reorder text.
func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F || r == 0x061C
}
