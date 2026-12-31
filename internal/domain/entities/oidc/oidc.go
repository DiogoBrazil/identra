// Package oidc defines pure, library-agnostic domain models and claim mapping rules
// for OpenID Connect and OAuth 2.0 flows.
package oidc

import (
	"encoding/json"
	"errors"
	"slices"
	"time"
	"uuid"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

var (
	ErrAuthorizationComplete = errors.New("authorization already completed")
	ErrInvalidAuthorization  = errors.New("invalid or expired authorization request")
	ErrRealmNotFound         = errors.New("realm not found")
	ErrRealmDisabled         = errors.New("realm is disabled")
)

// RealmInfo holds minimal realm identity resolved from the URL slug.
type RealmInfo struct {
	ID   uuid.UUID
	Slug string
}

// PendingAuthRequest carries authorization request metadata needed by the SSR SSO and consent flow.
type PendingAuthRequest struct {
	ID             string
	ClientRefID    uuid.UUID
	ClientID       string
	ClientName     string
	RedirectURI    string
	State          string
	Scopes         []string
	Prompt         []string
	MaxAge         *int
	RequireConsent bool
	UserID         uuid.UUID
	UserSessionID  uuid.UUID
	Authenticated  bool
	Consented      bool
	CodeIssued     bool
	CreatedAt      time.Time
	// LoginBindingHash is the SHA-256 of the login-binding cookie nonce set at /authorize. The
	// browser completing the flow must present a cookie whose hash matches this value. Empty for
	// requests created before the binding was introduced.
	LoginBindingHash []byte
}

// ClaimSubject carries everything claim construction needs to know about a user.
type ClaimSubject struct {
	UserID     uuid.UUID
	Attributes map[string]any
	// Schema is the realm's published schema. Without one no attribute is released.
	Schema *identityentity.SchemaDefinition
	Realm  realmentity.Settings
	// EmailVerified is released as email_verified alongside the email claim.
	EmailVerified bool
	// AvatarPublicURL is the opaque public URL of the user's profile photo when the realm
	// enables public_url on its avatar attribute; released as the OIDC picture claim.
	AvatarPublicURL string
}

// BuildClaims returns the attribute-derived claims for destination (DestinationAccessToken,
// DestinationIDToken or DestinationUserInfo). Protocol claims (sub, sid, aud, ...) are never produced here.
func BuildClaims(sub ClaimSubject, c cliententity.Client, scopes []string, destination string) map[string]any {
	out := map[string]any{}
	if sub.Schema == nil || sub.Attributes == nil {
		return out
	}
	if destination == cliententity.DestinationAccessToken && c.Settings.OpaqueAccessTokens() {
		return out
	}

	includeStandard := destination == cliententity.DestinationUserInfo ||
		(destination == cliententity.DestinationIDToken && c.Settings.StandardClaimsInIDToken) ||
		(destination == cliententity.DestinationAccessToken && c.Settings.StandardClaimsInAccessToken)
	if includeStandard {
		mapping := sub.Realm.EffectiveStandardClaims()
		for _, claimName := range sub.Realm.SortedStandardClaimNames() {
			std, ok := realmentity.LookupStandardClaim(claimName)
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
		if _, exists := out["picture"]; !exists &&
			sub.AvatarPublicURL != "" &&
			slices.Contains(scopes, "profile") &&
			(sub.Realm.StandardClaims == nil || len(sub.Realm.StandardClaims) > 0) {
			if attr, ok := sub.Schema.AvatarAttribute(); ok && attr.PublicURL {
				out["picture"] = sub.AvatarPublicURL
			}
		}
	}

	for _, m := range c.Settings.ClaimMappings {
		if !slices.Contains(m.EffectiveDestinations(), destination) || !slices.Contains(scopes, m.RequiredScope) {
			continue
		}
		if cliententity.IsReservedClaim(m.TargetClaim) {
			continue
		}
		attr, err := sub.Schema.CustomClaimSource(m.SourceAttribute, sub.Realm.RecoveryEmailAttribute)
		if err != nil || attr.EditableByUser && !sub.EmailVerified {
			continue
		}
		if v, ok := sub.Attributes[attr.Name]; ok && v != nil {
			out[m.TargetClaim] = v
		}
	}
	return out
}

// BlockedClaimSources lists the attributes that c maps to custom claims but that are withheld because
// users can edit them. The administrator has to change the mapping or the schema.
func BlockedClaimSources(sub ClaimSubject, c cliententity.Client) []string {
	if sub.Schema == nil {
		return nil
	}
	var blocked []string
	for _, m := range c.Settings.ClaimMappings {
		if _, err := sub.Schema.ClaimSource(m.SourceAttribute, nil); err != nil {
			continue
		}
		if _, err := sub.Schema.CustomClaimSource(m.SourceAttribute, sub.Realm.RecoveryEmailAttribute); err != nil && !slices.Contains(blocked, m.SourceAttribute) {
			blocked = append(blocked, m.SourceAttribute)
		}
	}
	return blocked
}

// DecodeClaimSubject builds a ClaimSubject from the raw JSON columns of users, user_schema_versions and realms.
func DecodeClaimSubject(userID uuid.UUID, rawAttrs, rawSchema, rawRealmSettings []byte) (ClaimSubject, error) {
	sub := ClaimSubject{UserID: userID}
	if len(rawRealmSettings) > 0 {
		if err := json.Unmarshal(rawRealmSettings, &sub.Realm); err != nil {
			return ClaimSubject{}, errors.New("invalid realm settings")
		}
	}
	if len(rawSchema) == 0 {
		return sub, nil
	}
	var schema identityentity.SchemaDefinition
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
