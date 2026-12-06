package audit

import (
	"context"
	"testing"

	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/platform/telemetry"
)

type captureRepo struct {
	events []Event
}

func (c *captureRepo) Record(_ context.Context, event Event) error {
	c.events = append(c.events, event)
	return nil
}

func (c *captureRepo) RecordTx(_ context.Context, _ database.DBTX, event Event) error {
	c.events = append(c.events, event)
	return nil
}

func TestAuditServiceRedactsSecretsAndAttachesCorrelation(t *testing.T) {
	repo := &captureRepo{}
	svc := NewService(repo)

	ctx := telemetry.WithCorrelationID(context.Background(), "corr-xyz")
	err := svc.Record(ctx, Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ResourceType: "admin_session",
		Outcome:      OutcomeSuccess,
		Metadata: map[string]any{
			"email":         "admin@example.com",
			"password":      "plaintext-pw",
			"refresh_token": "tok-123",
		},
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(repo.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(repo.events))
	}
	ev := repo.events[0]
	if ev.CorrelationID != "corr-xyz" {
		t.Fatalf("expected correlation_id corr-xyz, got %q", ev.CorrelationID)
	}
	if ev.Metadata["password"] != "[REDACTED]" || ev.Metadata["refresh_token"] != "[REDACTED]" {
		t.Fatalf("expected sensitive fields redacted, got %v", ev.Metadata)
	}
	if ev.Metadata["email"] != "admin@example.com" {
		t.Fatalf("expected email preserved, got %v", ev.Metadata["email"])
	}
}
