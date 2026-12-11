// Package reqmemo memoizes lookups for the lifetime of one request. A request opts in with With;
// without it every lookup runs. Only successful results are kept.
package reqmemo

import (
	"context"
	"sync"
)

type ctxKey struct{}

type memo struct {
	mu   sync.Mutex
	vals map[any]any
}

// With returns a context whose lookups through Do are memoized until the context is dropped.
func With(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKey{}, &memo{vals: map[any]any{}})
}

// Do returns the value memoized under key in ctx, or calls load and memoizes a successful result.
// key must be comparable and identify the lookup, its type included.
func Do[T any](ctx context.Context, key any, load func() (T, error)) (T, error) {
	m, ok := ctx.Value(ctxKey{}).(*memo)
	if !ok {
		return load()
	}
	m.mu.Lock()
	v, hit := m.vals[key]
	m.mu.Unlock()
	if hit {
		return v.(T), nil
	}
	out, err := load()
	if err == nil {
		m.mu.Lock()
		m.vals[key] = out
		m.mu.Unlock()
	}
	return out, err
}
