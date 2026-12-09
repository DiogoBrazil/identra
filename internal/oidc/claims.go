package oidc

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/realm"
)

// ClaimSubject carries everything claim construction needs to know about a user.
type ClaimSubject struct {
	UserID     uuid.UUID
	Attributes map[string]any
	// Schema is the realm's published schema. Without one no attribute is released.
	Schema *identity.SchemaDefinition
	Realm  realm.Settings
	// EmailVerified is released as email_verified alongside the email claim.
	EmailVerified bool
}

// BuildClaims returns the attribute-derived claims for destination (client.DestinationAccessToken,
// DestinationIDToken or DestinationUserInfo). Protocol claims (sub, sid, aud, ...) are never produced here.
//
// Rules:
//   - Realm standard claims (name, email, ...) require their OIDC scope. They always reach UserInfo and
//     reach the ID token or a JWT access token only when the client opts in.
//   - Client mappings require their scope and must list the destination.
//   - Sensitive, undeclared or type-incompatible attributes are never released.
func BuildClaims(sub ClaimSubject, c client.Client, scopes []string, destination string) map[string]any {
	out := map[string]any{}
	if sub.Schema == nil || sub.Attributes == nil {
		return out
	}
	if destination == client.DestinationAccessToken && c.Settings.OpaqueAccessTokens() {
		return out
	}

	includeStandard := destination == client.DestinationUserInfo ||
		(destination == client.DestinationIDToken && c.Settings.StandardClaimsInIDToken) ||
		(destination == client.DestinationAccessToken && c.Settings.StandardClaimsInAccessToken)
	if includeStandard {
		mapping := sub.Realm.EffectiveStandardClaims()
		for _, claimName := range sub.Realm.SortedStandardClaimNames() {
			std, ok := realm.LookupStandardClaim(claimName)
			if !ok || !slices.Contains(scopes, std.Scope) {
				continue
			}
			attr, err := sub.Schema.ClaimSource(mapping[claimName], std.AttributeTypes)
			if err != nil {
				continue
			}
			if v, ok := sub.Attributes[attr.Name]; ok && v != nil && v != "" {
				out[claimName] = v
				if claimName == "email" {
					// Only meaningful when the claim is the address the realm verifies.
					out["email_verified"] = sub.EmailVerified && attr.Name == sub.Realm.RecoveryEmailAttribute
				}
			}
		}
	}

	for _, m := range c.Settings.ClaimMappings {
		if !slices.Contains(m.EffectiveDestinations(), destination) || !slices.Contains(scopes, m.RequiredScope) {
			continue
		}
		if client.IsReservedClaim(m.TargetClaim) {
			continue
		}
		attr, err := sub.Schema.ClaimSource(m.SourceAttribute, nil)
		if err != nil {
			continue
		}
		if v, ok := sub.Attributes[attr.Name]; ok && v != nil {
			out[m.TargetClaim] = v
		}
	}
	return out
}

// PopulateUserInfo sets the subject and the claims BuildClaims allows for destination.
func PopulateUserInfo(userinfo *oidc.UserInfo, sub ClaimSubject, c client.Client, scopes []string, destination string) {
	userinfo.Subject = sub.UserID.String()
	for k, v := range BuildClaims(sub, c, scopes, destination) {
		userinfo.AppendClaims(k, v)
	}
}

// decodeClaimSubject builds a ClaimSubject from the raw JSON columns of users, user_schema_versions and realms.
func decodeClaimSubject(userID uuid.UUID, rawAttrs, rawSchema, rawRealmSettings []byte) (ClaimSubject, error) {
	sub := ClaimSubject{UserID: userID}
	if len(rawRealmSettings) > 0 {
		if err := json.Unmarshal(rawRealmSettings, &sub.Realm); err != nil {
			return ClaimSubject{}, errors.New("invalid realm settings")
		}
	}
	if len(rawSchema) == 0 {
		return sub, nil
	}
	var schema identity.SchemaDefinition
	if err := json.Unmarshal(rawSchema, &schema); err != nil {
		return ClaimSubject{}, errors.New("invalid profile schema")
	}
	sub.Schema = &schema
	if len(rawAttrs) > 0 {
		if err := json.Unmarshal(rawAttrs, &sub.Attributes); err != nil {
			return ClaimSubject{}, errors.New("invalid profile attributes")
		}
	}
	return sub, nil
}
