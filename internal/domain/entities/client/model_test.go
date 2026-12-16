package client

import (
	"slices"
	"testing"
)

func TestServiceAccountRequiresActiveConfidentialEnabledClient(t *testing.T) {
	enabled := Settings{ServiceAccount: &ServiceAccount{Enabled: true, Permissions: []string{ManagementPermissions[0]}}}
	base := Client{Status: StatusActive, ClientType: TypeConfidential, Settings: enabled}
	if !base.IsServiceAccount() || len(base.ServiceAccountPermissions()) != 1 {
		t.Fatal("an active confidential client with an enabled account is a service account")
	}
	empty := base
	empty.Settings = Settings{ServiceAccount: &ServiceAccount{Enabled: true}}
	if !empty.IsServiceAccount() || empty.ServiceAccountPermissions() != nil {
		t.Fatal("an enabled account without permissions is still a service account, with no permission")
	}
	for name, c := range map[string]Client{
		"disabled client": {Status: StatusDisabled, ClientType: TypeConfidential, Settings: enabled},
		"public client":   {Status: StatusActive, ClientType: TypePublic, Settings: enabled},
		"account off":     {Status: StatusActive, ClientType: TypeConfidential, Settings: Settings{ServiceAccount: &ServiceAccount{Permissions: enabled.ServiceAccount.Permissions}}},
	} {
		if c.IsServiceAccount() || c.ServiceAccountPermissions() != nil {
			t.Fatalf("%s must not be a service account", name)
		}
	}
}

func TestFilterRequestedScopesEnforcesAllowedScopes(t *testing.T) {
	disabled := false
	c := Client{AllowedScopes: []string{"profile", "email", "offline_access", "api:read"}}

	got := c.FilterRequestedScopes([]string{"openid", "profile", "phone", "address", "api:read", "admin", "profile"})
	if want := []string{"openid", "profile", "api:read"}; !slices.Equal(got, want) {
		t.Fatalf("standard and custom scopes outside the allowed list must be dropped: got %v, want %v", got, want)
	}
	if got := c.FilterRequestedScopes([]string{"openid", "offline_access"}); !slices.Equal(got, []string{"openid", "offline_access"}) {
		t.Fatalf("offline_access must be kept when allowed and refresh tokens are enabled, got %v", got)
	}

	c.Settings.RefreshTokenEnabled = &disabled
	if got := c.FilterRequestedScopes([]string{"openid", "offline_access"}); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("offline_access must be dropped when refresh tokens are disabled, got %v", got)
	}
	if c.ScopeAllowed("offline_access") {
		t.Fatal("ScopeAllowed must refuse offline_access when refresh tokens are disabled")
	}
	if got := (Client{}).FilterRequestedScopes([]string{"openid", "email"}); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("openid is always kept, got %v", got)
	}
}
