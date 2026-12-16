// Package imaging sanitizes uploaded images with the Go image decoders.
package imaging

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"

	"golang.org/x/image/webp"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var _ outbound.LogoSanitizer = (*LogoSanitizer)(nil)

// format pairs the decoders of one accepted image format.
type format struct {
	name         string
	decode       func(io.Reader) (image.Image, error)
	decodeConfig func(io.Reader) (image.Config, error)
}

var (
	formatPNG  = format{"png", png.Decode, png.DecodeConfig}
	formatJPEG = format{"jpeg", jpeg.Decode, jpeg.DecodeConfig}
	formatWebP = format{"webp", webp.Decode, webp.DecodeConfig}
)

// LogoSanitizer accepts PNG, JPEG and WebP logos and stores them as PNG.
type LogoSanitizer struct{}

// NewLogoSanitizer returns a LogoSanitizer.
func NewLogoSanitizer() *LogoSanitizer { return &LogoSanitizer{} }

// Sanitize identifies the format by its signature, checks the dimensions from the header before
// decoding the pixels (a small file cannot expand into a huge bitmap), decodes the whole image and
// re-encodes it as PNG. Re-encoding drops EXIF, ICC, text chunks, trailing bytes and any other
// payload a polyglot file could carry.
func (s *LogoSanitizer) Sanitize(raw []byte) (realmentity.Logo, error) {
	if len(raw) == 0 {
		return realmentity.Logo{}, detail(realmentity.ErrInvalidLogo, "the file is empty")
	}
	if len(raw) > realmentity.MaxLogoUploadBytes {
		return realmentity.Logo{}, detail(realmentity.ErrLogoTooLarge, "the file must have at most 512 KiB")
	}
	f, ok := sniff(raw)
	if !ok {
		return realmentity.Logo{}, realmentity.ErrUnsupportedLogoFormat
	}
	cfg, err := f.decodeConfig(bytes.NewReader(raw))
	if err != nil {
		return realmentity.Logo{}, detail(realmentity.ErrInvalidLogo, "the image is damaged or not a valid "+f.name)
	}
	if err := checkSides(cfg.Width, cfg.Height); err != nil {
		return realmentity.Logo{}, err
	}
	img, err := f.decode(bytes.NewReader(raw))
	if err != nil {
		return realmentity.Logo{}, detail(realmentity.ErrInvalidLogo, "the image is damaged or not a valid "+f.name)
	}
	b := img.Bounds()
	if err := checkSides(b.Dx(), b.Dy()); err != nil {
		return realmentity.Logo{}, err
	}
	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&out, img); err != nil {
		return realmentity.Logo{}, detail(realmentity.ErrInvalidLogo, "the image could not be converted")
	}
	if out.Len() > realmentity.MaxLogoStoredBytes {
		return realmentity.Logo{}, detail(realmentity.ErrLogoTooLarge, "the converted image exceeds 1 MiB; use a smaller or simpler image")
	}
	sum := sha256.Sum256(out.Bytes())
	return realmentity.Logo{
		ContentType: realmentity.LogoContentType,
		Data:        out.Bytes(),
		SHA256:      hex.EncodeToString(sum[:]),
		Width:       b.Dx(),
		Height:      b.Dy(),
	}, nil
}

// sniff picks the decoder from the file signature only.
func sniff(raw []byte) (format, bool) {
	switch {
	case bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")):
		return formatPNG, true
	case bytes.HasPrefix(raw, []byte{0xFF, 0xD8, 0xFF}):
		return formatJPEG, true
	case len(raw) >= 12 && bytes.Equal(raw[:4], []byte("RIFF")) && bytes.Equal(raw[8:12], []byte("WEBP")):
		return formatWebP, true
	default:
		return format{}, false
	}
}

func checkSides(w, h int) error {
	if w < realmentity.MinLogoSide || h < realmentity.MinLogoSide || w > realmentity.MaxLogoSide || h > realmentity.MaxLogoSide {
		return detail(realmentity.ErrInvalidLogo, fmt.Sprintf("each side must be between %d and %d pixels (got %dx%d)",
			realmentity.MinLogoSide, realmentity.MaxLogoSide, w, h))
	}
	return nil
}

func detail(sentinel error, msg string) error {
	return errors.Join(sentinel, errors.New(msg))
}
