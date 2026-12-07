package realm

import (
	"regexp"
	"slices"
	"sort"
)

// StandardClaim describes an OpenID Connect Core 1.0 §5.1 standard claim that a realm
// may populate from one of its dynamic user attributes.
type StandardClaim struct {
	Name  string
	Scope string
	// AttributeTypes lists the dynamic attribute types accepted as the claim source.
	AttributeTypes []string
}

var standardClaims = []StandardClaim{
	{Name: "name", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "given_name", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "family_name", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "middle_name", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "nickname", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "preferred_username", Scope: "profile", AttributeTypes: []string{"string", "email"}},
	{Name: "profile", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "picture", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "website", Scope: "profile", AttributeTypes: []string{"string"}},
	{Name: "gender", Scope: "profile", AttributeTypes: []string{"string", "enum"}},
	{Name: "birthdate", Scope: "profile", AttributeTypes: []string{"date"}},
	{Name: "zoneinfo", Scope: "profile", AttributeTypes: []string{"string", "enum"}},
	{Name: "locale", Scope: "profile", AttributeTypes: []string{"string", "enum"}},
	{Name: "email", Scope: "email", AttributeTypes: []string{"email"}},
	{Name: "phone_number", Scope: "phone", AttributeTypes: []string{"phone"}},
}

// legacyStandardClaims preserves the name-based mapping used before realms could configure
// standard claims explicitly. It applies only while Settings.StandardClaims is nil.
var legacyStandardClaims = map[string]string{
	"name":               "name",
	"given_name":         "given_name",
	"family_name":        "family_name",
	"preferred_username": "preferred_username",
	"email":              "email",
	"phone_number":       "phone_number",
}

var attributeNameRegexp = regexp.MustCompile(`^[a-z][a-z0-9_]{1,48}$`)

// StandardClaims returns the catalogue of standard claims a realm may map.
func StandardClaims() []StandardClaim {
	out := make([]StandardClaim, len(standardClaims))
	for i, c := range standardClaims {
		c.AttributeTypes = slices.Clone(c.AttributeTypes)
		out[i] = c
	}
	return out
}

// LookupStandardClaim returns the catalogue entry for name.
func LookupStandardClaim(name string) (StandardClaim, bool) {
	for _, c := range standardClaims {
		if c.Name == name {
			return c, true
		}
	}
	return StandardClaim{}, false
}

// IsStandardClaim reports whether name is a standard OIDC claim governed by realm mapping.
// Client-specific mappings must not target these names, so a claim has a single source.
func IsStandardClaim(name string) bool {
	_, ok := LookupStandardClaim(name)
	return ok || name == "email_verified" || name == "phone_number_verified" || name == "address" || name == "updated_at"
}

// EffectiveStandardClaims returns claim → attribute pairs in a stable order.
func (s Settings) EffectiveStandardClaims() map[string]string {
	if s.StandardClaims == nil {
		return legacyStandardClaims
	}
	return s.StandardClaims
}

// SortedStandardClaimNames returns the configured claim names sorted for deterministic output.
func (s Settings) SortedStandardClaimNames() []string {
	m := s.EffectiveStandardClaims()
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func validateStandardClaims(m map[string]string) error {
	for claim, attr := range m {
		if _, ok := LookupStandardClaim(claim); !ok {
			return fmtError(ErrInvalidSettings, "standard_claims contains an unsupported claim: "+claim)
		}
		if !attributeNameRegexp.MatchString(attr) {
			return fmtError(ErrInvalidSettings, "standard_claims has an invalid attribute name for "+claim)
		}
	}
	return nil
}
