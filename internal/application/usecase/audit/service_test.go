package audit

import (
	"context"
	"testing"

	"github.com/google/uuid"

	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	"github.com/DiogoBrazil/identra/internal/shared/correlation"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

func TestAuditServiceRedactsSecretsAndAttachesCorrelation(t *testing.T) {
	repo := &fakes.AuditRepository{}
	svc := NewService(repo)

	ctx := correlation.WithCorrelationID(context.Background(), "corr-xyz")
	err := svc.Record(ctx, auditentity.Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ResourceType: "admin_session",
		Outcome:      auditentity.OutcomeSuccess,
		Metadata: map[string]any{
			"email":         "admin@example.com",
			"password":      "plaintext-pw",
			"refresh_token": "tok-123",
		},
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(repo.Events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(repo.Events))
	}
	ev := repo.Events[0]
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
	repo := &fakes.AuditRepository{}
	svc := NewService(repo)
	realmID := uuid.New()

	for i := 0; i < 3; i++ {
		_ = svc.Record(context.Background(), auditentity.Event{
			RealmID:      &realmID,
			EventType:    "user.login",
			ActorType:    "user",
			ResourceType: "session",
			Outcome:      auditentity.OutcomeSuccess,
		})
	}
	_ = svc.Record(context.Background(), auditentity.Event{
		EventType:    "admin.login",
		ActorType:    "administrator",
		ResourceType: "admin_session",
		Outcome:      auditentity.OutcomeFailure,
	})

	realmEvents, err := svc.List(context.Background(), auditentity.ListFilter{
		RealmID:   &realmID,
		EventType: "user.login",
		Outcome:   auditentity.OutcomeSuccess,
		Limit:     0,
		Offset:    -5,
	})
	if err != nil {
		t.Fatalf("List realm events: %v", err)
	}
	if len(realmEvents) != 3 {
		t.Fatalf("expected 3 realm events, got %d", len(realmEvents))
	}

	globalEvents, err := svc.List(context.Background(), auditentity.ListFilter{Limit: 500})
	if err != nil {
		t.Fatalf("List global events: %v", err)
	}
	if len(globalEvents) != 1 || globalEvents[0].EventType != "admin.login" {
		t.Fatalf("unexpected global events: %+v", globalEvents)
	}
}
