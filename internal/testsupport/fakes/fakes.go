// Package fakes provides lightweight in-memory implementations of outbound ports
// for isolated unit testing of application use cases and inbound handlers.
package fakes

import (
	"context"
	"sync"

	"github.com/google/uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
)

var (
	_ outbound.TxManager       = (*TxManager)(nil)
	_ outbound.AuditRepository = (*AuditRepository)(nil)
)

// TxManager executes transactional callbacks directly in-memory while recording scope invocations.
type TxManager struct {
	mu    sync.Mutex
	Calls []string
}

func (m *TxManager) WithinRealm(ctx context.Context, realmID uuid.UUID, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	m.Calls = append(m.Calls, "realm:"+realmID.String())
	m.mu.Unlock()
	return fn(ctx)
}

func (m *TxManager) WithinGlobalAudit(ctx context.Context, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	m.Calls = append(m.Calls, "global_audit")
	m.mu.Unlock()
	return fn(ctx)
}

func (m *TxManager) WithinGlobalNotify(ctx context.Context, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	m.Calls = append(m.Calls, "global_notify")
	m.mu.Unlock()
	return fn(ctx)
}

func (m *TxManager) WithinTx(ctx context.Context, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	m.Calls = append(m.Calls, "tx")
	m.mu.Unlock()
	return fn(ctx)
}

// AuditRepository captures audit events in memory and supports filtered listing.
type AuditRepository struct {
	mu     sync.Mutex
	Events []auditentity.Event
}

func (r *AuditRepository) Record(_ context.Context, event auditentity.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Events = append(r.Events, event)
	return nil
}

func (r *AuditRepository) List(_ context.Context, filter auditentity.ListFilter) ([]auditentity.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]auditentity.Event, 0)
	for _, ev := range r.Events {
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
		return []auditentity.Event{}, nil
	}
	end := filter.Offset + filter.Limit
	if end > len(out) {
		end = len(out)
	}
	return out[filter.Offset:end], nil
}
