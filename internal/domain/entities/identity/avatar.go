package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Limits of user profile photos (avatars).
const (
	// MaxAvatarUploadBytes caps an uploaded profile photo before it is decoded.
	MaxAvatarUploadBytes = 2 * 1024 * 1024
	// MaxAvatarStoredBytes caps the normalized square PNG stored for the user.
	MaxAvatarStoredBytes = 512 * 1024
	// MinAvatarSide and MaxAvatarSide bound each side of an uploaded image, in pixels.
	MinAvatarSide = 64
	MaxAvatarSide = 4096
	// AvatarStoredSide is the maximum side (in pixels) after center-cropping and resizing.
	AvatarStoredSide = 256
	// MaxAvatarAspectRatio limits how elongated an uploaded photo can be (at most 3:1).
	MaxAvatarAspectRatio = 3
	// AvatarContentType is the format every sanitized user avatar is stored and served in.
	AvatarContentType = "image/png"
	// AvatarPublicTokenBytes is the entropy (256 bits) of an opaque public avatar token.
	AvatarPublicTokenBytes = 32
	// AvatarPublicTokenLen is the exact base64url (unpadded) length of AvatarPublicTokenBytes.
	AvatarPublicTokenLen = 43
)

var (
	ErrInvalidAvatar           = errors.New("invalid user avatar")
	ErrAvatarTooLarge          = errors.New("user avatar is too large")
	ErrUnsupportedAvatarFormat = errors.New("unsupported user avatar format: use PNG, JPEG or WebP")
	ErrAvatarNotFound          = errors.New("user has no profile photo")
	ErrAvatarNotEnabled        = errors.New("profile photo attribute is not enabled in the realm schema")
	ErrAvatarNotEditable       = errors.New("profile photo is not editable by user")
)

// AvatarRef identifies a user's stored profile photo without its bytes. SHA256 (hex) changes with
// every new image, so it also versions the authenticated avatar URL. URL is only populated by
// delivery adapters when the realm enables public_url on its avatar attribute.
type AvatarRef struct {
	SHA256      string `json:"sha256"`
	URL         string `json:"url,omitempty"`
	PublicToken string `json:"-"`
}

// Avatar is a sanitized user profile photo: verified by signature, EXIF-oriented, center-cropped
// to a square, scaled to at most AvatarStoredSide, and re-encoded as a plain PNG.
type Avatar struct {
	ContentType string
	Data        []byte
	SHA256      string
	PublicToken string
	Width       int
	Height      int
}

// NewAvatarPublicToken generates a cryptographically random 256-bit unpadded base64url token
// suitable for revocable public avatar URLs.
func NewAvatarPublicToken() (string, error) {
	buf := make([]byte, AvatarPublicTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate avatar public token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidAvatarPublicToken reports whether token is a 43-character unpadded base64url string.
func ValidAvatarPublicToken(token string) bool {
	if len(token) != AvatarPublicTokenLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// AvatarPublicURL builds the revocable public URL for a user avatar under issuer,
// or an empty string when issuer is empty or publicToken is invalid.
func AvatarPublicURL(issuer, publicToken string) string {
	issuer = strings.TrimRight(issuer, "/")
	if issuer == "" || !ValidAvatarPublicToken(publicToken) {
		return ""
	}
	return issuer + "/static/avatars/" + publicToken
}
