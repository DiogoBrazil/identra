package notify

import (
	"strings"
	"testing"
)

func TestSecurityNoticeTemplates(t *testing.T) {
	const approve, cancel = "https://id.test/approve", "https://id.test/cancel"
	for _, locale := range []string{"pt-BR", "en"} {
		base := map[string]any{"realm": "Acme", "locale": locale, "new_email": "new@x.test", "cancel_link": cancel, "approve_link": ""}
		if _, body := RenderTemplate("email_change_notice", base); strings.Contains(body, approve) || !strings.Contains(body, cancel) {
			t.Errorf("%s: a notice without approval must only offer the cancel link: %q", locale, body)
		}
		base["approve_link"] = approve
		_, body := RenderTemplate("email_change_notice", base)
		if strings.Index(body, cancel) < 0 || strings.Index(body, approve) < strings.Index(body, cancel) {
			t.Errorf("%s: both links are needed, cancel first: %q", locale, body)
		}
		for _, name := range []string{"email_change_completed", "mfa_activated"} {
			subject, body := RenderTemplate(name, base)
			if !strings.Contains(subject, "Acme") || strings.Contains(body, "http") || subject == "Identra security notification" {
				t.Errorf("%s/%s: expected a link-free notice naming the realm, got %q / %q", locale, name, subject, body)
			}
		}
	}
}
