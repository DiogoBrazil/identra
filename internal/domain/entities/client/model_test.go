package client

import "testing"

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
