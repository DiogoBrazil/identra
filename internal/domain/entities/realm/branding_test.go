package realm

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeSubtitle(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"only spaces", "  \t \n ", ""},
		{"trim and collapse", "  Portal   do\tcliente \n", "Portal do cliente"},
		{"html is plain text", "<script>alert(1)</script>", "<script>alert(1)</script>"},
		{"accents and emoji", "Área do servidor 🔐", "Área do servidor 🔐"},
		{"exactly 60 runes", strings.Repeat("é", 60), strings.Repeat("é", 60)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeSubtitle(tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNormalizeSubtitleRejects(t *testing.T) {
	cases := map[string]string{
		"61 runes":         strings.Repeat("a", 61),
		"null byte":        "abc\x00def",
		"escape":           "abc\x1bdef",
		"rtl override":     "abc‮def",
		"isolate":          "abc⁦def",
		"invalid utf8":     "abc\xffdef",
		"collapses to 61+": strings.Repeat("ab ", 21),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NormalizeSubtitle(in); !errors.Is(err, ErrInvalidSubtitle) {
				t.Fatalf("expected ErrInvalidSubtitle, got %v", err)
			}
		})
	}
}
