package outbound

import realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"

// LogoSanitizer turns an uploaded image into a safe realm logo. It identifies the format from the
// content alone (never from a file name or declared Content-Type), checks size and dimensions,
// decodes the whole image and re-encodes it, so no metadata or extra payload reaches storage.
type LogoSanitizer interface {
	// Sanitize returns realm.ErrLogoTooLarge, realm.ErrUnsupportedLogoFormat or
	// realm.ErrInvalidLogo (joined with a detail message) when raw is not an acceptable logo.
	Sanitize(raw []byte) (realmentity.Logo, error)
}
