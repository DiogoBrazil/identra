package outbound

import identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"

// AvatarSanitizer turns an uploaded image into a safe, normalized square PNG user avatar. It
// identifies the format from the content alone (never from a file name or declared Content-Type),
// checks size, dimensions and aspect ratio before full pixel decode, applies JPEG EXIF orientation,
// center-crops to 1:1, scales down to at most AvatarStoredSide and re-encodes as PNG.
type AvatarSanitizer interface {
	// Sanitize returns identity.ErrAvatarTooLarge, identity.ErrUnsupportedAvatarFormat or
	// identity.ErrInvalidAvatar (joined with a detail message) when raw is not acceptable.
	Sanitize(raw []byte) (identityentity.Avatar, error)
}
