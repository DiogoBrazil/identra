package auth

import "testing"

func TestRateLimitKeyFoldsIdentifierVariants(t *testing.T) {
	same := map[string][]string{
		"cpf":   {"123.456.789-09", "12345678909", " 123 456 789 09 ", "123-456-789.09"},
		"phone": {"+55 (11) 99999-9999", "+5511999999999", "+55-11-99999-9999"},
		"email": {"Dora@Example.com", " dora@example.com"},
	}
	for name, variants := range same {
		want := rateLimitKey(variants[0])
		for _, v := range variants[1:] {
			if got := rateLimitKey(v); got != want {
				t.Errorf("%s: %q keyed %q, want %q like %q", name, v, got, want, variants[0])
			}
		}
	}
	// Separators only fold in numeric identifiers: two e-mails differing by a dot stay distinct.
	if rateLimitKey("j.doe@example.com") == rateLimitKey("jdoe@example.com") {
		t.Error("e-mail addresses must keep their dots")
	}
}
