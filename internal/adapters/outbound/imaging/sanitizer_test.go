package imaging

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"os"
	"strings"
	"testing"

	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func testImage(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 0x63, A: 0xC0})
		}
	}
	return img
}

func encodePNG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func encodeJPEG(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// pngChunks lists the chunk types of a PNG file.
func pngChunks(t *testing.T, data []byte) []string {
	t.Helper()
	var out []string
	for i := 8; i+8 <= len(data); {
		n := int(data[i])<<24 | int(data[i+1])<<16 | int(data[i+2])<<8 | int(data[i+3])
		out = append(out, string(data[i+4:i+8]))
		i += 12 + n
	}
	return out
}

func TestSanitizeAcceptsPNGJPEGAndWebP(t *testing.T) {
	webpData, err := os.ReadFile("testdata/logo.webp")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		data       []byte
		w, h       int
		keepsAlpha bool
	}{
		"png":  {encodePNG(t, testImage(200, 50)), 200, 50, true},
		"jpeg": {encodeJPEG(t, testImage(64, 64)), 64, 64, false},
		"webp": {webpData, 96, 48, true},
	}
	s := NewLogoSanitizer()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logo, err := s.Sanitize(tc.data)
			if err != nil {
				t.Fatalf("Sanitize: %v", err)
			}
			if logo.ContentType != "image/png" || logo.Width != tc.w || logo.Height != tc.h {
				t.Fatalf("unexpected logo %s %dx%d", logo.ContentType, logo.Width, logo.Height)
			}
			if len(logo.SHA256) != 64 {
				t.Fatalf("sha256 = %q", logo.SHA256)
			}
			decoded, err := png.Decode(bytes.NewReader(logo.Data))
			if err != nil {
				t.Fatalf("stored logo is not a PNG: %v", err)
			}
			if b := decoded.Bounds(); b.Dx() != tc.w || b.Dy() != tc.h {
				t.Fatalf("stored logo has %v, aspect ratio changed", b)
			}
			if tc.keepsAlpha {
				if _, _, _, a := decoded.At(1, 1).RGBA(); a == 0xFFFF {
					t.Fatal("transparency was lost")
				}
			}
			again, _ := s.Sanitize(tc.data)
			if again.SHA256 != logo.SHA256 {
				t.Fatal("sanitizing the same image must give the same digest")
			}
		})
	}
}

func TestSanitizeStripsMetadataAndTrailingPayload(t *testing.T) {
	src := encodePNG(t, testImage(64, 64))
	// Insert a tEXt chunk after IHDR (8-byte signature + 25-byte IHDR chunk), and append an HTML
	// payload after IEND, as a polyglot would.
	text := pngChunk("tEXt", []byte("Comment\x00<script>alert(1)</script>"))
	poly := append(append(append([]byte{}, src[:33]...), text...), src[33:]...)
	poly = append(poly, []byte("<html><script>alert(1)</script></html>")...)

	logo, err := NewLogoSanitizer().Sanitize(poly)
	if err != nil {
		t.Fatalf("Sanitize: %v", err)
	}
	if bytes.Contains(logo.Data, []byte("<script>")) || bytes.Contains(logo.Data, []byte("tEXt")) {
		t.Fatal("stored logo kept the embedded payload")
	}
	for _, c := range pngChunks(t, logo.Data) {
		switch c {
		case "IHDR", "PLTE", "tRNS", "IDAT", "IEND":
		default:
			t.Fatalf("stored logo has unexpected chunk %q", c)
		}
	}
}

func TestSanitizeRejects(t *testing.T) {
	var gifBuf bytes.Buffer
	pal := image.NewPaletted(image.Rect(0, 0, 64, 64), color.Palette{color.Black, color.White})
	if err := gif.Encode(&gifBuf, pal, nil); err != nil {
		t.Fatal(err)
	}
	valid := encodePNG(t, testImage(64, 64))
	cases := map[string]struct {
		data []byte
		want error
	}{
		"empty":              {nil, realmentity.ErrInvalidLogo},
		"svg":                {[]byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`), realmentity.ErrUnsupportedLogoFormat},
		"html":               {[]byte(`<!DOCTYPE html><script>alert(1)</script>`), realmentity.ErrUnsupportedLogoFormat},
		"gif":                {gifBuf.Bytes(), realmentity.ErrUnsupportedLogoFormat},
		"png magic only":     {[]byte("\x89PNG\r\n\x1a\n<script>alert(1)</script>"), realmentity.ErrInvalidLogo},
		"truncated png":      {valid[:len(valid)/2], realmentity.ErrInvalidLogo},
		"webp magic only":    {[]byte("RIFF\x10\x00\x00\x00WEBPVP8 garbage"), realmentity.ErrInvalidLogo},
		"too small":          {encodePNG(t, testImage(16, 64)), realmentity.ErrInvalidLogo},
		"too large side":     {encodePNG(t, image.NewGray(image.Rect(0, 0, 1025, 40))), realmentity.ErrInvalidLogo},
		"too many bytes":     {append(append([]byte{}, valid...), make([]byte, realmentity.MaxLogoUploadBytes)...), realmentity.ErrLogoTooLarge},
		"decompression bomb": {bombPNG(t), realmentity.ErrInvalidLogo},
	}
	s := NewLogoSanitizer()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Sanitize(tc.data); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}
}

// pngChunk builds a PNG chunk with a valid CRC.
func pngChunk(typ string, payload []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	out = append(out, typ...)
	out = append(out, payload...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(append([]byte(typ), payload...)))
}

// bombPNG is a small file whose header declares a 30000x30000 image with a valid CRC: the
// dimension check must refuse it before any pixel is decoded.
func bombPNG(t *testing.T) []byte {
	t.Helper()
	data := encodePNG(t, image.NewGray(image.Rect(0, 0, 40, 40)))
	if string(data[12:16]) != "IHDR" {
		t.Fatal("unexpected PNG layout")
	}
	ihdr := append([]byte{}, data[16:29]...)
	binary.BigEndian.PutUint32(ihdr[0:4], 30000)
	binary.BigEndian.PutUint32(ihdr[4:8], 30000)
	out := append([]byte{}, data[:8]...)
	out = append(out, pngChunk("IHDR", ihdr)...)
	return append(out, data[33:]...)
}

func TestSanitizeReportsBombDimensions(t *testing.T) {
	_, err := NewLogoSanitizer().Sanitize(bombPNG(t))
	if err == nil || !strings.Contains(err.Error(), "30000x30000") {
		t.Fatalf("expected the dimension check to reject the bomb, got %v", err)
	}
}
