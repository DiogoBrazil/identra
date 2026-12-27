package identity

import "errors"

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
// every new image, so it also versions the authenticated avatar URL.
type AvatarRef struct {
	SHA256 string `json:"sha256"`
}

// Avatar is a sanitized user profile photo: verified by signature, EXIF-oriented, center-cropped
// to a square, scaled to at most AvatarStoredSide, and re-encoded as a plain PNG.
type Avatar struct {
	ContentType string
	Data        []byte
	SHA256      string
	Width       int
	Height      int
}
