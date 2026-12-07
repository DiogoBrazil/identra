package audit

import (
	"context"
	"testing"

	"github.com/google/uuid"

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

func (c *captureRepo) List(_ context.Context, filter ListFilter) ([]Event, error) {
	out := make([]Event, 0)
	for _, ev := range c.events {
		if filter.RealmID == nil && ev.RealmID != nil {
			continue
		}
		if filter.RealmID != nil && (ev.RealmID == nil || *ev.RealmID != *filter.RealmID) {
			continue
		}
		if filter.EventType != "" && ev.EventType != filter.EventType {
			continue
		}
		if filter.Outcome != "" && ev.Outcome != filter.Outcome {
			continue
		}
		out = append(out, ev)
	}
	if filter.Offset >= len(out) {
		return []Event{}, nil
	}
	end := filter.Offset + filter.Limit
	if end > len(out) {
		end = len(out)
	}
	return out[filter.Offset:end], nil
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

func TestAuditServiceListClampsPaginationAndFilters(t *testing.T) {
	repo := &captureRepo{}
	svc := NewService(repo)
	realmID := uuid.New()

	for i := 0; i < 3; i++ {
		_ = svc.Record(context.Background(), Event{
			RealmID:      &realmID,
			EventType:    "user.login",
			ActorType:    "user",
			ResourceType: "session",
			Outcome:      OutcomeSuccess,
		})
	}
	_ = svc.Record(context.Background(), Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ResourceType: "admin_session",
		Outcome:      OutcomeFailure,
	})

	realmEvents, err := svc.List(context.Background(), ListFilter{
		RealmID:   &realmID,
		EventType: "user.login",
		Outcome:   OutcomeSuccess,
		Limit:     0,
		Offset:    -5,
	})
	if err != nil {
		t.Fatalf("List realm events: %v", err)
	}
	if len(realmEvents) != 3 {
		t.Fatalf("expected 3 realm events, got %d", len(realmEvents))
	}

	globalEvents, err := svc.List(context.Background(), ListFilter{Limit: 500})
	if err != nil {
		t.Fatalf("List global events: %v", err)
	}
	if len(globalEvents) != 1 || globalEvents[0].EventType != "admin.login" {
		t.Fatalf("unexpected global events: %+v", globalEvents)
	}
}
