package client

import (
	"testing"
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
