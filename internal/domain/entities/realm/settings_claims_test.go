package realm

import (
	"errors"
	"testing"
)

func TestSettingsValidateStandardClaimsAndRecovery(t *testing.T) {
	valid := DefaultSettings()
	valid.StandardClaims = map[string]string{"email": "work_email", "name": "full_name"}
	valid.PasswordResetEnabled = true
	valid.RecoveryEmailAttribute = "work_email"
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid settings, got %v", err)
	}

	cases := map[string]func(*Settings){
		"unknown claim":           func(s *Settings) { s.StandardClaims = map[string]string{"sub": "id_number"} },
		"invalid attribute name":  func(s *Settings) { s.StandardClaims = map[string]string{"email": "Work-Email"} },
		"reset without attribute": func(s *Settings) { s.PasswordResetEnabled = true; s.RecoveryEmailAttribute = "" },
		"invalid recovery name":   func(s *Settings) { s.RecoveryEmailAttribute = "1email" },
		"signup without e-mail":   func(s *Settings) { s.SelfRegistrationEnabled = true; s.RecoveryEmailAttribute = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := DefaultSettings()
			mutate(&s)
			if err := s.Validate(); !errors.Is(err, ErrInvalidSettings) {
				t.Fatalf("expected ErrInvalidSettings, got %v", err)
			}
		})
	}
}

func TestEffectiveStandardClaimsKeepsLegacyMappingWhenUnset(t *testing.T) {
	legacy := DefaultSettings()
	if got := legacy.EffectiveStandardClaims()["email"]; got != "email" {
		t.Fatalf("legacy mapping must map email to the same-name attribute, got %q", got)
	}
	custom := DefaultSettings()
	custom.StandardClaims = map[string]string{"name": "full_name"}
	eff := custom.EffectiveStandardClaims()
	if eff["name"] != "full_name" || eff["email"] != "" {
		t.Fatalf("an explicit mapping must release only the configured claims, got %v", eff)
	}
}

func TestEmailChangeCurrentConfirmationSetting(t *testing.T) {
	if got := DefaultSettings().EmailChangeCurrentConfirmation; got != EmailChangeConfirmationWithoutMFA {
		t.Fatalf("default = %q", got)
	}
	for value, ok := range map[string]bool{"": true, "without_mfa": true, "never": true, "always": false, "NEVER": false} {
		if err := (Settings{EmailChangeCurrentConfirmation: value}).Validate(); (err == nil) != ok {
			t.Errorf("%q: err = %v", value, err)
		}
	}
}
