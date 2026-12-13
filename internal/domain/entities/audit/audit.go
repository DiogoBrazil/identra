// Package audit defines pure domain models for security and administrative audit logging.
package audit

import (
	"time"
	"uuid"
)

// Outcome classifies the result of an audited action.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeDenied  Outcome = "denied"
)

// Actor types recorded in Event.ActorType.
const (
	ActorAdministrator = "administrator"
	// ActorUser is an end user acting on their own account.
	ActorUser = "user"
	// ActorCLI is the operator command line.
	ActorCLI = "cli"
	// ActorClient is a service account acting through the realm management API.
	ActorClient = "client"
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
