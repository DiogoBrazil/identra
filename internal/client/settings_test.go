package client

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestSettingsValidateTokenOptions(t *testing.T) {
	base := DefaultSettings()
	if err := base.Validate(); err != nil {
		t.Fatalf("default settings must be valid: %v", err)
	}
	if !base.RefreshTokensAllowed() || base.OpaqueAccessTokens() {
		t.Fatal("defaults must allow refresh tokens and issue JWT access tokens")
	}
	disabled := false
	off := DefaultSettings()
	off.RefreshTokenEnabled = &disabled
	if off.RefreshTokensAllowed() {
		t.Fatal("refresh_token_enabled=false must disable refresh tokens")
	}

	cases := map[string]func(*Settings){
		"access ttl too long":    func(s *Settings) { s.AccessTokenTTLSeconds = 3600 },
		"id ttl too short":       func(s *Settings) { s.IDTokenTTLSeconds = 10 },
		"refresh ttl too long":   func(s *Settings) { s.RefreshTokenTTLSeconds = 90 * 86400 },
		"unknown token format":   func(s *Settings) { s.AccessTokenFormat = "paseto" },
		"opaque with std claims": func(s *Settings) { s.AccessTokenFormat = AccessTokenFormatOpaque; s.StandardClaimsInAccessToken = true },
		"opaque with AT mapping": func(s *Settings) {
			s.AccessTokenFormat = AccessTokenFormatOpaque
			s.ClaimMappings = []ClaimMapping{{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org", Destinations: []string{DestinationAccessToken}}}
		},
		"reserved claim": func(s *Settings) {
			s.ClaimMappings = []ClaimMapping{{SourceAttribute: "department", TargetClaim: "sub", RequiredScope: "org"}}
		},
		"standard claim name": func(s *Settings) {
			s.ClaimMappings = []ClaimMapping{{SourceAttribute: "department", TargetClaim: "email", RequiredScope: "org"}}
		},
		"duplicate target": func(s *Settings) {
			s.ClaimMappings = []ClaimMapping{
				{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org"},
				{SourceAttribute: "team", TargetClaim: "dept", RequiredScope: "org"},
			}
		},
		"unknown destination": func(s *Settings) {
			s.ClaimMappings = []ClaimMapping{{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org", Destinations: []string{"logout_token"}}}
		},
		"invalid scope": func(s *Settings) {
			s.ClaimMappings = []ClaimMapping{{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org scope"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := DefaultSettings()
			mutate(&s)
			if err := s.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestClaimMappingScopesMustBeAllowedByClient(t *testing.T) {
	svc := NewService(newMemClientRepo())
	ctx := context.Background()
	realmID := uuid.New()
	settings := DefaultSettings()
	settings.ClaimMappings = []ClaimMapping{{SourceAttribute: "department", TargetClaim: "dept", RequiredScope: "org"}}
	_, err := svc.Create(ctx, realmID, nil, CreateParams{
		ClientID: "scoped-app", Name: "Scoped", ClientType: TypePublic,
		RedirectURIs: []string{"https://app.example.test/cb"}, AllowedScopes: []string{"openid", "profile"}, Settings: &settings,
	})
	if !errors.Is(err, ErrInvalidClientConfig) {
		t.Fatalf("expected mapping scope outside allowed scopes to be rejected, got %v", err)
	}
	res, err := svc.Create(ctx, realmID, nil, CreateParams{
		ClientID: "scoped-app", Name: "Scoped", ClientType: TypePublic,
		RedirectURIs: []string{"https://app.example.test/cb"}, AllowedScopes: []string{"openid", "org"}, Settings: &settings,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Update(ctx, realmID, nil, UpdateParams{ID: res.Client.ID, ExpectedVersion: res.Client.Version, AllowedScopes: []string{"openid"}}); !errors.Is(err, ErrInvalidClientConfig) {
		t.Fatalf("removing a scope still required by a mapping must fail, got %v", err)
	}
}
