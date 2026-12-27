package imaging

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	"image/png"

	"golang.org/x/image/draw"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

var _ outbound.AvatarSanitizer = (*AvatarSanitizer)(nil)

// AvatarSanitizer accepts PNG, JPEG and WebP profile photos, validates bounds and aspect ratio
// before full pixel decode, normalizes JPEG EXIF orientation, center-crops to 1:1, scales down to
// at most 256x256 px and re-encodes as a clean PNG.
type AvatarSanitizer struct{}

// NewAvatarSanitizer returns an AvatarSanitizer.
func NewAvatarSanitizer() *AvatarSanitizer { return &AvatarSanitizer{} }

// Sanitize validates, crops, resizes and re-encodes raw into a normalized square PNG avatar.
func (s *AvatarSanitizer) Sanitize(raw []byte) (identityentity.Avatar, error) {
	if len(raw) == 0 {
		return identityentity.Avatar{}, detail(identityentity.ErrInvalidAvatar, "the file is empty")
	}
	if len(raw) > identityentity.MaxAvatarUploadBytes {
		return identityentity.Avatar{}, detail(identityentity.ErrAvatarTooLarge, "the file must have at most 2 MiB")
	}
	f, ok := sniff(raw)
	if !ok {
		return identityentity.Avatar{}, identityentity.ErrUnsupportedAvatarFormat
	}
	cfg, err := f.decodeConfig(bytes.NewReader(raw))
	if err != nil {
		return identityentity.Avatar{}, detail(identityentity.ErrInvalidAvatar, "the image is damaged or not a valid "+f.name)
	}
	if err := checkAvatarGeometry(cfg.Width, cfg.Height); err != nil {
		return identityentity.Avatar{}, err
	}
	img, err := f.decode(bytes.NewReader(raw))
	if err != nil {
		return identityentity.Avatar{}, detail(identityentity.ErrInvalidAvatar, "the image is damaged or not a valid "+f.name)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if err := checkAvatarGeometry(w, h); err != nil {
		return identityentity.Avatar{}, err
	}

	// Center-crop to a square and downscale to at most AvatarStoredSide before applying EXIF
	// orientation so large smartphone JPEGs never need a full-size oriented copy in memory.
	side := min(w, h)
	cropX := b.Min.X + (w-side)/2
	cropY := b.Min.Y + (h-side)/2
	cropRect := image.Rect(cropX, cropY, cropX+side, cropY+side)

	target := min(side, identityentity.AvatarStoredSide)
	dst := image.NewNRGBA(image.Rect(0, 0, target, target))
	if side > target {
		draw.CatmullRom.Scale(dst, dst.Bounds(), img, cropRect, draw.Src, nil)
	} else {
		draw.Copy(dst, image.Point{}, img, cropRect, draw.Src, nil)
	}

	if f.name == "jpeg" {
		if orient := readJPEGEXIFOrientation(raw); orient > 1 && orient <= 8 {
			dst = applySquareOrientation(dst, orient)
		}
	}

	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&out, dst); err != nil {
		return identityentity.Avatar{}, detail(identityentity.ErrInvalidAvatar, "the image could not be converted")
	}
	if out.Len() > identityentity.MaxAvatarStoredBytes {
		return identityentity.Avatar{}, detail(identityentity.ErrAvatarTooLarge, "the converted image exceeds 512 KiB; use a smaller or simpler image")
	}
	sum := sha256.Sum256(out.Bytes())
	return identityentity.Avatar{
		ContentType: identityentity.AvatarContentType,
		Data:        out.Bytes(),
		SHA256:      hex.EncodeToString(sum[:]),
		Width:       target,
		Height:      target,
	}, nil
}

func checkAvatarGeometry(w, h int) error {
	if w < identityentity.MinAvatarSide || h < identityentity.MinAvatarSide ||
		w > identityentity.MaxAvatarSide || h > identityentity.MaxAvatarSide {
		return detail(identityentity.ErrInvalidAvatar, fmt.Sprintf("each side must be between %d and %d pixels (got %dx%d)",
			identityentity.MinAvatarSide, identityentity.MaxAvatarSide, w, h))
	}
	if w > h*identityentity.MaxAvatarAspectRatio || h > w*identityentity.MaxAvatarAspectRatio {
		return detail(identityentity.ErrInvalidAvatar, fmt.Sprintf("aspect ratio must be at most %d:1 (got %dx%d)",
			identityentity.MaxAvatarAspectRatio, w, h))
	}
	return nil
}

// readJPEGEXIFOrientation parses the TIFF Orientation tag (0x0112) from a JPEG APP1 Exif segment.
// Any missing or malformed EXIF metadata safely returns 1 (no rotation).
func readJPEGEXIFOrientation(raw []byte) int {
	if len(raw) < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
		return 1
	}
	pos := 2
	for pos < len(raw) {
		if raw[pos] != 0xFF {
			return 1
		}
		for pos < len(raw) && raw[pos] == 0xFF {
			pos++
		}
		if pos >= len(raw) {
			return 1
		}
		marker := raw[pos]
		pos++
		// SOS (0xDA) or EOI (0xD9) ends the metadata section.
		if marker == 0xDA || marker == 0xD9 {
			return 1
		}
		// Standalone markers without payload length.
		if (marker >= 0xD0 && marker <= 0xD8) || marker == 0x01 {
			continue
		}
		if pos+2 > len(raw) {
			return 1
		}
		segLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(raw) {
			return 1
		}
		payload := raw[pos+2 : pos+segLen]
		pos += segLen

		if marker == 0xE1 && len(payload) >= 14 && bytes.Equal(payload[:6], []byte("Exif\x00\x00")) {
			if orient := parseTIFFOrientation(payload[6:]); orient >= 1 && orient <= 8 {
				return orient
			}
			return 1
		}
	}
	return 1
}

func parseTIFFOrientation(tiff []byte) int {
	if len(tiff) < 8 {
		return 1
	}
	var bo binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 1
	}
	if bo.Uint16(tiff[2:4]) != 42 {
		return 1
	}
	ifdOff := int(bo.Uint32(tiff[4:8]))
	if ifdOff < 8 || ifdOff+2 > len(tiff) {
		return 1
	}
	count := int(bo.Uint16(tiff[ifdOff : ifdOff+2]))
	for i := range count {
		entry := ifdOff + 2 + i*12
		if entry+12 > len(tiff) {
			break
		}
		tag := bo.Uint16(tiff[entry : entry+2])
		if tag != 0x0112 {
			continue
		}
		fieldType := bo.Uint16(tiff[entry+2 : entry+4])
		numVals := bo.Uint32(tiff[entry+4 : entry+8])
		if fieldType == 3 && numVals == 1 {
			val := int(bo.Uint16(tiff[entry+8 : entry+10]))
			if val >= 1 && val <= 8 {
				return val
			}
		}
		return 1
	}
	return 1
}

// applySquareOrientation applies EXIF orientations 2..8 to a square NRGBA image.
func applySquareOrientation(src *image.NRGBA, orient int) *image.NRGBA {
	n := src.Bounds().Dx()
	dst := image.NewNRGBA(image.Rect(0, 0, n, n))
	for y := range n {
		for x := range n {
			var dx, dy int
			switch orient {
			case 2:
				dx, dy = n-1-x, y
			case 3:
				dx, dy = n-1-x, n-1-y
			case 4:
				dx, dy = x, n-1-y
			case 5:
				dx, dy = y, x
			case 6:
				dx, dy = n-1-y, x
			case 7:
				dx, dy = n-1-y, n-1-x
			case 8:
				dx, dy = y, n-1-x
			default:
				dx, dy = x, y
			}
			si := src.PixOffset(x, y)
			di := dst.PixOffset(dx, dy)
			copy(dst.Pix[di:di+4], src.Pix[si:si+4])
		}
	}
	return dst
}
