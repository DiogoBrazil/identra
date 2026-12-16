package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

func TestIdempotentCreateRetryConflictAndConcurrency(t *testing.T) {
	store := fakes.NewMemorySecurityStore()
	h := NewHandler(Deps{Tx: &fakes.TxManager{}, Idempotency: store})
	principal := Principal{RealmID: uuid.NewV7(), ClientRefID: uuid.NewV7(), ClientID: "svc"}
	var calls atomic.Int32
	next := func(w http.ResponseWriter, _ *http.Request, _ Principal) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"1"`)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"created-once"}`))
	}
	run := func(body, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://sso.example.test/api/v1/users", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.serveIdempotentCreate(w, r, principal, next)
		return w
	}

	first := run(`{"name":"alice"}`, "operation-1")
	retry := run(`{"name":"alice"}`, "operation-1")
	if first.Code != http.StatusCreated || retry.Code != http.StatusCreated || first.Body.String() != retry.Body.String() || retry.Header().Get("ETag") != `"1"` {
		t.Fatalf("retry mismatch: first=%d/%s retry=%d/%s", first.Code, first.Body, retry.Code, retry.Body)
	}
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d, want 1", calls.Load())
	}
	if got := run(`{"name":"bob"}`, "operation-1"); got.Code != http.StatusConflict {
		t.Fatalf("same key with different content = %d, want 409", got.Code)
	}
	if calls.Load() != 1 {
		t.Fatal("conflicting retry reached the business handler")
	}

	const concurrent = 8
	responses := make([]*httptest.ResponseRecorder, concurrent)
	var wg sync.WaitGroup
	for i := range concurrent {
		wg.Add(1)
		go func() {
			defer wg.Done()
			responses[i] = run(`{"name":"concurrent"}`, "operation-concurrent")
		}()
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Fatalf("concurrent retries executed %d total handlers, want 2", calls.Load())
	}
	for _, response := range responses {
		if response.Code != http.StatusCreated || response.Body.String() != first.Body.String() {
			t.Fatalf("concurrent response = %d/%s", response.Code, response.Body)
		}
	}
}

func TestIdempotentCreateRequiresPersistence(t *testing.T) {
	h := NewHandler(Deps{})
	r := httptest.NewRequest(http.MethodPost, "https://sso.example.test/api/v1/users", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	h.serveIdempotentCreate(w, r, Principal{RealmID: uuid.NewV7(), ClientRefID: uuid.NewV7()}, func(http.ResponseWriter, *http.Request, Principal) {
		t.Fatal("handler called without idempotency persistence")
	})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
}

func TestIdempotentCreateRejectsMalformedKeys(t *testing.T) {
	h := NewHandler(Deps{Tx: &fakes.TxManager{}, Idempotency: fakes.NewMemorySecurityStore()})
	for name, keys := range map[string][]string{
		"missing":   nil,
		"empty":     {""},
		"space":     {"bad key"},
		"control":   {"bad\nkey"},
		"too long":  {strings.Repeat("x", maxIdempotencyKeyBytes+1)},
		"duplicate": {"one", "two"},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "https://sso.example.test/api/v1/users", strings.NewReader(`{}`))
			for _, key := range keys {
				r.Header.Add("Idempotency-Key", key)
			}
			w := httptest.NewRecorder()
			h.serveIdempotentCreate(w, r, Principal{RealmID: uuid.NewV7(), ClientRefID: uuid.NewV7()}, func(http.ResponseWriter, *http.Request, Principal) {
				t.Fatal("business handler ran with malformed idempotency key")
			})
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", w.Code)
			}
		})
	}
}
