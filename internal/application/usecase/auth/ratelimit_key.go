package auth

import (
	"strings"

	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
)

// rateLimitKey folds a login identifier the way the identity lookup does (Unicode NFKC, case and
// surrounding space), so spelling variants of one account share a single attempt budget.
func rateLimitKey(raw string) string {
	return strings.ToLower(identityentity.CleanUnicode(strings.TrimSpace(raw)))
}
