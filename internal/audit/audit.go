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
	ID            uuid.UUID      `json:"id"`
	RealmID       *uuid.UUID     `json:"realm_id,omitempty"`
	EventType     string         `json:"event_type"`
	ActorType     string         `json:"actor_type"`
	ActorID       *uuid.UUID     `json:"actor_id,omitempty"`
	ResourceType  string         `json:"resource_type"`
	ResourceID    string         `json:"resource_id,omitempty"`
	Outcome       Outcome        `json:"outcome"`
	CorrelationID string         `json:"correlation_id,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	OccurredAt    time.Time      `json:"occurred_at"`
}

// ListFilter narrows audit log queries within either a single realm or global events.
type ListFilter struct {
	RealmID   *uuid.UUID
	EventType string
	Outcome   Outcome
	Limit     int
	Offset    int
}

// Repository persists and queries audit events in an append-only store.
type Repository interface {
	Record(ctx context.Context, event Event) error
	RecordTx(ctx context.Context, tx database.DBTX, event Event) error
	List(ctx context.Context, filter ListFilter) ([]Event, error)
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

// List returns audit events matching filter with clamped pagination bounds.
func (s *Service) List(ctx context.Context, filter ListFilter) ([]Event, error) {
	if s == nil || s.repo == nil {
		return []Event{}, nil
	}
	if filter.Limit <= 0 {
		filter.Limit = 25
	} else if filter.Limit > 100 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	return s.repo.List(ctx, filter)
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

// List queries audit events scoped either to a specific realm or to global (realm_id IS NULL) events.
func (r *PostgresRepository) List(ctx context.Context, filter ListFilter) ([]Event, error) {
	events := make([]Event, 0)
	scanRows := func(rows pgx.Rows) error {
		defer rows.Close()
		for rows.Next() {
			var (
				ev         Event
				resourceID *string
				corrID     *string
				outcomeStr string
				metaBytes  []byte
			)
			if err := rows.Scan(
				&ev.ID, &ev.RealmID, &ev.EventType, &ev.ActorType, &ev.ActorID,
				&ev.ResourceType, &resourceID, &outcomeStr, &corrID, &metaBytes, &ev.OccurredAt,
			); err != nil {
				return fmt.Errorf("scan audit event: %w", err)
			}
			ev.Outcome = Outcome(outcomeStr)
			if resourceID != nil {
				ev.ResourceID = *resourceID
			}
			if corrID != nil {
				ev.CorrelationID = *corrID
			}
			if len(metaBytes) > 0 {
				var m map[string]any
				if err := json.Unmarshal(metaBytes, &m); err != nil {
					return fmt.Errorf("unmarshal audit metadata: %w", err)
				}
				ev.Metadata = m
			}
			events = append(events, ev)
		}
		return rows.Err()
	}

	if filter.RealmID != nil {
		err := database.WithinRealmTx(ctx, r.pool, *filter.RealmID, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `
				SELECT id, realm_id, event_type, actor_type, actor_id,
				       resource_type, resource_id, outcome, correlation_id, metadata, occurred_at
				FROM audit_events
				WHERE realm_id = $1
				  AND ($2::text = '' OR event_type = $2)
				  AND ($3::text = '' OR outcome = $3)
				ORDER BY occurred_at DESC
				LIMIT $4 OFFSET $5
			`, *filter.RealmID, filter.EventType, string(filter.Outcome), filter.Limit, filter.Offset)
			if err != nil {
				return fmt.Errorf("query realm audit events: %w", err)
			}
			return scanRows(rows)
		})
		return events, err
	}

	err := database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, realm_id, event_type, actor_type, actor_id,
			       resource_type, resource_id, outcome, correlation_id, metadata, occurred_at
			FROM audit_events
			WHERE realm_id IS NULL
			  AND ($1::text = '' OR event_type = $1)
			  AND ($2::text = '' OR outcome = $2)
			ORDER BY occurred_at DESC
			LIMIT $3 OFFSET $4
		`, filter.EventType, string(filter.Outcome), filter.Limit, filter.Offset)
		if err != nil {
			return fmt.Errorf("query global audit events: %w", err)
		}
		return scanRows(rows)
	})
	return events, err
}
