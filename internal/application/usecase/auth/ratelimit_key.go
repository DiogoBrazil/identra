package auth

import (
	"strings"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

// rateLimitKey folds a login identifier the way the identity lookup does (Unicode NFKC, case and
// surrounding space), so spelling variants of one account share a single attempt budget. A numeric
// identifier (CPF or E.164 phone) also loses the separators their normalizers ignore ('.', '-',
// '(', ')' and spaces): "123.456.789-09" and "12345678909" are the same account and the same budget.
func rateLimitKey(raw string) string {
	key := strings.ToLower(identityentity.CleanUnicode(strings.TrimSpace(raw)))
	if digits, ok := numericIdentifier(key); ok {
		return digits
	}
	return key
}

// numericIdentifier drops identifier separators and reports whether what is left is an optional
// leading '+' followed by digits only.
func numericIdentifier(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	digits := 0
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
			digits++
		case r == '+' && i == 0:
			b.WriteRune(r)
		case r == '.' || r == '-' || r == '(' || r == ')' || r == ' ':
		default:
			return "", false
		}
	}
	return b.String(), digits > 0
}
