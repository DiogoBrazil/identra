package audit

import (
	"context"
	"testing"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

// TestPrepareEventAttachesClientIP verifies D-2: the source IP from the request context is attached
// to audit metadata (surviving redaction) so authentication failures and denials are correlatable.
func TestPrepareEventAttachesClientIP(t *testing.T) {
	ctx := correlation.WithClientIP(context.Background(), "203.0.113.7")
	ev, err := PrepareEvent(ctx, auditentity.Event{
		EventType: "auth.login.failed", ActorType: "user", ResourceType: "session",
		Metadata: map[string]any{"reason": "invalid_password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ev.Metadata["client_ip"] != "203.0.113.7" {
		t.Fatalf("expected client_ip in metadata, got %v", ev.Metadata["client_ip"])
	}

	// Without an IP in context, metadata is untouched (no empty client_ip key).
	ev2, err := PrepareEvent(context.Background(), auditentity.Event{
		EventType: "auth.login.failed", ActorType: "user", ResourceType: "session",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, present := ev2.Metadata["client_ip"]; present {
		t.Fatalf("did not expect a client_ip key without an IP in context, got %v", ev2.Metadata)
	}
}
