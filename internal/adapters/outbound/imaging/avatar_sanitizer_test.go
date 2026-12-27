package imaging

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os"
	"strings"
	"testing"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

func TestAvatarSanitizeCropsResizesAndNormalizes(t *testing.T) {
	webpData, err := os.ReadFile("testdata/logo.webp")
	if err != nil {
		t.Fatal(err)
	}
	// logo.webp is 96x48 (height < 64), so verify rejection on < 64 separately; build valid cases here.
	_ = webpData

	s := NewAvatarSanitizer()

	// 1. Large rectangular JPEG (600x300, ratio 2:1) -> center-cropped square, resized to 256x256 PNG.
	rect := image.NewNRGBA(image.Rect(0, 0, 600, 300))
	for y := range 300 {
		for x := range 600 {
			c := color.NRGBA{R: 0x10, G: 0x20, B: 0xF0, A: 0xFF} // blue sides
			if x >= 150 && x < 450 {
				c = color.NRGBA{R: 0xF0, G: 0x20, B: 0x10, A: 0xFF} // red center square
			}
			rect.Set(x, y, c)
		}
	}
	av, err := s.Sanitize(encodeJPEG(t, rect))
	if err != nil {
		t.Fatalf("Sanitize rectangular JPEG: %v", err)
	}
	if av.ContentType != "image/png" || av.Width != 256 || av.Height != 256 {
		t.Fatalf("unexpected avatar metadata: %s %dx%d", av.ContentType, av.Width, av.Height)
	}
	if len(av.SHA256) != 64 {
		t.Fatalf("sha256 = %q", av.SHA256)
	}
	decoded, err := png.Decode(bytes.NewReader(av.Data))
	if err != nil {
		t.Fatalf("decode stored PNG: %v", err)
	}
	if b := decoded.Bounds(); b.Dx() != 256 || b.Dy() != 256 {
		t.Fatalf("stored PNG bounds = %v, want 256x256", b)
	}
	// Center pixel must come from the red center square, not the blue edges.
	r, _, bVal, _ := decoded.At(128, 128).RGBA()
	if r < 0xC000 || bVal > 0x4000 {
		t.Fatalf("center crop lost expected center color: R=%#x B=%#x", r, bVal)
	}

	// 2. Small square PNG with alpha (128x128) -> kept at 128x128 without upscaling, preserving alpha.
	small, err := s.Sanitize(encodePNG(t, testImage(128, 128)))
	if err != nil {
		t.Fatalf("Sanitize 128x128 PNG: %v", err)
	}
	if small.Width != 128 || small.Height != 128 {
		t.Fatalf("expected 128x128 without upscale, got %dx%d", small.Width, small.Height)
	}
	decSmall, err := png.Decode(bytes.NewReader(small.Data))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, a := decSmall.At(1, 1).RGBA(); a == 0xFFFF {
		t.Fatal("transparency was lost")
	}

	// 3. Deterministic digest.
	again, err := s.Sanitize(encodePNG(t, testImage(128, 128)))
	if err != nil || again.SHA256 != small.SHA256 {
		t.Fatalf("expected deterministic sha256, got %v / %q vs %q", err, again.SHA256, small.SHA256)
	}
}

func TestAvatarSanitizeAppliesJPEGEXIFOrientation(t *testing.T) {
	// Create a 128x128 image with a distinct red top-left quadrant and blue elsewhere.
	img := image.NewNRGBA(image.Rect(0, 0, 128, 128))
	for y := range 128 {
		for x := range 128 {
			c := color.NRGBA{R: 0x10, G: 0x20, B: 0xEE, A: 0xFF}
			if x < 64 && y < 64 {
				c = color.NRGBA{R: 0xEE, G: 0x20, B: 0x10, A: 0xFF}
			}
			img.Set(x, y, c)
		}
	}
	var rawBuf bytes.Buffer
	if err := jpeg.Encode(&rawBuf, img, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatal(err)
	}
	// Inject EXIF APP1 with Orientation = 6 (90 deg CW): top-left moves to top-right.
	withEXIF := injectJPEGEXIFOrientation(rawBuf.Bytes(), 6)

	av, err := NewAvatarSanitizer().Sanitize(withEXIF)
	if err != nil {
		t.Fatalf("Sanitize JPEG with EXIF orientation 6: %v", err)
	}
	dec, err := png.Decode(bytes.NewReader(av.Data))
	if err != nil {
		t.Fatal(err)
	}
	// After 90 deg CW rotation, top-right (100, 20) should be red and top-left (20, 20) blue.
	rTR, _, bTR, _ := dec.At(100, 20).RGBA()
	rTL, _, bTL, _ := dec.At(20, 20).RGBA()
	if rTR < 0xB000 || bTR > 0x5000 {
		t.Fatalf("expected top-right to be red after EXIF 6 rotation, got R=%#x B=%#x", rTR, bTR)
	}
	if bTL < 0xB000 || rTL > 0x5000 {
		t.Fatalf("expected top-left to be blue after EXIF 6 rotation, got R=%#x B=%#x", rTL, bTL)
	}
	// EXIF segment must not survive re-encoding.
	if bytes.Contains(av.Data, []byte("Exif")) {
		t.Fatal("stored avatar retained EXIF metadata")
	}
}

func TestAvatarSanitizeStripsPolyglotPayload(t *testing.T) {
	src := encodePNG(t, testImage(128, 128))
	text := pngChunk("tEXt", []byte("Comment\x00<script>alert(1)</script>"))
	poly := append(append(append([]byte{}, src[:33]...), text...), src[33:]...)
	poly = append(poly, []byte("<html><script>alert(1)</script></html>")...)

	av, err := NewAvatarSanitizer().Sanitize(poly)
	if err != nil {
		t.Fatalf("Sanitize polyglot: %v", err)
	}
	if bytes.Contains(av.Data, []byte("<script>")) || bytes.Contains(av.Data, []byte("tEXt")) {
		t.Fatal("stored avatar kept embedded payload")
	}
}

func TestAvatarSanitizeRejectsInvalidInputs(t *testing.T) {
	var gifBuf bytes.Buffer
	pal := image.NewPaletted(image.Rect(0, 0, 128, 128), color.Palette{color.Black, color.White})
	if err := gif.Encode(&gifBuf, pal, nil); err != nil {
		t.Fatal(err)
	}
	valid := encodePNG(t, testImage(128, 128))
	smallWebP, err := os.ReadFile("testdata/logo.webp") // 96x48 (< 64 height)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]struct {
		data []byte
		want error
	}{
		"empty":              {nil, identityentity.ErrInvalidAvatar},
		"svg":                {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`), identityentity.ErrUnsupportedAvatarFormat},
		"html":               {[]byte(`<!DOCTYPE html><script>alert(1)</script>`), identityentity.ErrUnsupportedAvatarFormat},
		"gif":                {gifBuf.Bytes(), identityentity.ErrUnsupportedAvatarFormat},
		"truncated png":      {valid[:len(valid)/2], identityentity.ErrInvalidAvatar},
		"too small":          {encodePNG(t, testImage(48, 128)), identityentity.ErrInvalidAvatar},
		"webp too small":     {smallWebP, identityentity.ErrInvalidAvatar},
		"ratio over 3:1":     {encodePNG(t, image.NewGray(image.Rect(0, 0, 400, 100))), identityentity.ErrInvalidAvatar},
		"tall ratio over 3":  {encodePNG(t, image.NewGray(image.Rect(0, 0, 100, 400))), identityentity.ErrInvalidAvatar},
		"too large side":     {avatarBombPNG(t, 4097, 200), identityentity.ErrInvalidAvatar},
		"decompression bomb": {avatarBombPNG(t, 30000, 30000), identityentity.ErrInvalidAvatar},
		"too many bytes":     {append(append([]byte{}, valid...), make([]byte, identityentity.MaxAvatarUploadBytes)...), identityentity.ErrAvatarTooLarge},
	}

	s := NewAvatarSanitizer()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Sanitize(tc.data); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}
}

func TestAvatarSanitizeBombReportsDimensionsBeforeDecode(t *testing.T) {
	_, err := NewAvatarSanitizer().Sanitize(avatarBombPNG(t, 25000, 25000))
	if err == nil || !strings.Contains(err.Error(), "25000x25000") {
		t.Fatalf("expected header dimension check error, got %v", err)
	}
}

func avatarBombPNG(t *testing.T, w, h uint32) []byte {
	t.Helper()
	data := encodePNG(t, image.NewGray(image.Rect(0, 0, 64, 64)))
	ihdr := append([]byte{}, data[16:29]...)
	binary.BigEndian.PutUint32(ihdr[0:4], w)
	binary.BigEndian.PutUint32(ihdr[4:8], h)
	out := append([]byte{}, data[:8]...)
	out = append(out, pngChunk("IHDR", ihdr)...)
	return append(out, data[33:]...)
}

func injectJPEGEXIFOrientation(jpegBytes []byte, orient uint16) []byte {
	// Little-endian TIFF header + 1 IFD0 entry (tag 0x0112, SHORT, count=1, value=orient).
	var tiff bytes.Buffer
	tiff.WriteString("II")
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(42))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(8))
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(1))
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(0x0112))
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(3))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(1))
	_ = binary.Write(&tiff, binary.LittleEndian, orient)
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(0))
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(0))

	payload := append([]byte("Exif\x00\x00"), tiff.Bytes()...)
	seg := []byte{0xFF, 0xE1}
	seg = binary.BigEndian.AppendUint16(seg, uint16(len(payload)+2))
	seg = append(seg, payload...)

	out := append([]byte{}, jpegBytes[:2]...)
	out = append(out, seg...)
	return append(out, jpegBytes[2:]...)
}
