package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

var _ outbound.AuditRepository = (*AuditRepository)(nil)

// AuditRepository implements outbound.AuditRepository over PostgreSQL 19 with RLS enforcement.
type AuditRepository struct {
	pool *pgxpool.Pool
}

// NewAuditRepository creates a PostgreSQL-backed audit repository.
func NewAuditRepository(pool *pgxpool.Pool) *AuditRepository {
	return &AuditRepository{pool: pool}
}

// Record inserts an audit event inside the appropriate RLS-scoped transaction
// (joining an active context-bound transaction when present).
func (r *AuditRepository) Record(ctx context.Context, event auditentity.Event) error {
	if event.RealmID != nil {
		return database.WithinRealmTx(ctx, r.pool, *event.RealmID, func(tx pgx.Tx) error {
			return insertAuditEventTx(ctx, tx, event)
		})
	}
	return database.WithinGlobalAuditTx(ctx, r.pool, func(tx pgx.Tx) error {
		return insertAuditEventTx(ctx, tx, event)
	})
}

func insertAuditEventTx(ctx context.Context, tx database.DBTX, event auditentity.Event) error {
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
func (r *AuditRepository) List(ctx context.Context, filter auditentity.ListFilter) ([]auditentity.Event, error) {
	events := make([]auditentity.Event, 0)
	scanRows := func(rows pgx.Rows) error {
		defer rows.Close()
		for rows.Next() {
			var (
				ev         auditentity.Event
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
			ev.Outcome = auditentity.Outcome(outcomeStr)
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
