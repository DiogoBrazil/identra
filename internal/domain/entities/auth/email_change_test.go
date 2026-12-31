package auth

import (
	"testing"
	"time"

	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

func TestCurrentEmailConfirmationRequired(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	withoutMFA := realmentity.Settings{EmailChangeCurrentConfirmation: realmentity.EmailChangeConfirmationWithoutMFA}
	never := realmentity.Settings{EmailChangeCurrentConfirmation: realmentity.EmailChangeConfirmationNever}

	for _, tc := range []struct {
		name     string
		settings realmentity.Settings
		totp     TOTPStatus
		verified bool
		want     bool
	}{
		{"no factor", withoutMFA, TOTPStatus{}, true, true},
		{"unset realm value means without_mfa", realmentity.Settings{}, TOTPStatus{}, true, true},
		{"pending enrollment is no factor", withoutMFA, TOTPStatus{Pending: true}, true, true},
		{"factor activated today", withoutMFA, TOTPStatus{Enabled: true, ConfirmedAt: ago(time.Hour)}, true, true},
		{"one second short of the minimum age", withoutMFA, TOTPStatus{Enabled: true, ConfirmedAt: ago(EmailChangeMFAMinAge - time.Second)}, true, true},
		{"at the minimum age", withoutMFA, TOTPStatus{Enabled: true, ConfirmedAt: ago(EmailChangeMFAMinAge)}, true, false},
		{"factor older than the record", withoutMFA, TOTPStatus{Enabled: true}, true, false},
		{"realm opted out", never, TOTPStatus{}, true, false},
		{"current address absent or never verified", withoutMFA, TOTPStatus{}, false, false},
	} {
		if got := CurrentEmailConfirmationRequired(tc.settings, tc.totp, tc.verified, now); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
