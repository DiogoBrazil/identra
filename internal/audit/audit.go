package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/platform/telemetry"
)

// Outcome classifies the result of an audited action.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeDenied  Outcome = "denied"
)

// Event represents an append-only security or administrative audit record.
type Event struct {
	ID            uuid.UUID
	RealmID       *uuid.UUID
	EventType     string
	ActorType     string
	ActorID       *uuid.UUID
	ResourceType  string
	ResourceID    string
	Outcome       Outcome
	CorrelationID string
	Metadata      map[string]any
	OccurredAt    time.Time
}

// Repository persists audit events in an append-only store.
type Repository interface {
	Record(ctx context.Context, event Event) error
	RecordTx(ctx context.Context, tx database.DBTX, event Event) error
}

// Service records sanitized audit events with correlation IDs.
type Service struct {
	repo Repository
}

// NewService creates an audit Service.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// Record sanitizes metadata, attaches context correlation ID, and persists event.
func (s *Service) Record(ctx context.Context, event Event) error {
	if s == nil || s.repo == nil {
		return nil
	}
	prepared, err := prepareEvent(ctx, event)
	if err != nil {
		return err
	}
	return s.repo.Record(ctx, prepared)
}

// RecordTx persists a sanitized audit event inside an existing database transaction.
func (s *Service) RecordTx(ctx context.Context, tx database.DBTX, event Event) error {
	if s == nil || s.repo == nil {
		return nil
	}
	prepared, err := prepareEvent(ctx, event)
	if err != nil {
		return err
	}
	return s.repo.RecordTx(ctx, tx, prepared)
}

func prepareEvent(ctx context.Context, event Event) (Event, error) {
	if event.EventType == "" || event.ActorType == "" || event.ResourceType == "" {
		return Event{}, errors.New("audit event_type, actor_type, and resource_type are required")
	}
	if event.Outcome == "" {
		event.Outcome = OutcomeSuccess
	}
	if event.CorrelationID == "" {
		event.CorrelationID = telemetry.CorrelationID(ctx)
		if event.CorrelationID == "" {
			event.CorrelationID = telemetry.RequestID(ctx)
		}
	}
	if event.Metadata != nil {
		event.Metadata = telemetry.RedactMap(event.Metadata)
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	return event, nil
}

// PostgresRepository implements Repository over PostgreSQL 19 with RLS enforcement.
type PostgresRepository struct {
	pool *pgxpool.Pool
}

// NewPostgresRepository creates a PostgreSQL-backed audit repository.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

// Record inserts an audit event inside the appropriate RLS-scoped transaction.
func (r *PostgresRepository) Record(ctx context.Context, event Event) error {
	if event.RealmID != nil {
		return database.WithinRealmTx(ctx, r.pool, *event.RealmID, func(tx pgx.Tx) error {
			return r.RecordTx(ctx, tx, event)
		})
	}
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		return r.RecordTx(ctx, tx, event)
	})
}

// RecordTx inserts an audit event on an already-configured transaction.
func (r *PostgresRepository) RecordTx(ctx context.Context, tx database.DBTX, event Event) error {
	metaBytes := []byte("{}")
	if len(event.Metadata) > 0 {
		var err error
		metaBytes, err = json.Marshal(event.Metadata)
		if err != nil {
			return fmt.Errorf("marshal audit metadata: %w", err)
		}
	}

	var resourceID *string
	if event.ResourceID != "" {
		resourceID = &event.ResourceID
	}
	var corrID *string
	if event.CorrelationID != "" {
		corrID = &event.CorrelationID
	}

	_, err := tx.Exec(ctx, `
		INSERT INTO audit_events (
			realm_id, event_type, actor_type, actor_id,
			resource_type, resource_id, outcome, correlation_id, metadata, occurred_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, event.RealmID, event.EventType, event.ActorType, event.ActorID,
		event.ResourceType, resourceID, string(event.Outcome), corrID, metaBytes, event.OccurredAt)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}
