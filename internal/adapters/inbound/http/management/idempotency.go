package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/http/httpapi"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

const (
	maxManagementBodyBytes = 1 << 20
	maxIdempotencyKeyBytes = 128
	idempotencyRetention   = 24 * time.Hour
)

// errDiscardIdempotentResponse rolls back the claim together with any partial work, so the
// response is returned without being recorded and a retry with the same key runs afresh.
var errDiscardIdempotentResponse = errors.New("discard unrecordable idempotent response")

type bufferedManagementResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newBufferedManagementResponse() *bufferedManagementResponse {
	return &bufferedManagementResponse{header: make(http.Header)}
}

func (w *bufferedManagementResponse) Header() http.Header { return w.header }
func (w *bufferedManagementResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *bufferedManagementResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}
func (w *bufferedManagementResponse) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
func (w *bufferedManagementResponse) snapshot() oidcentity.IdempotentResponse {
	return oidcentity.IdempotentResponse{
		StatusCode: w.statusCode(),
		Headers:    idempotentHeaders(w.header),
		Body:       bytes.Clone(w.body.Bytes()),
	}
}

func idempotentHeaders(source http.Header) map[string]string {
	out := make(map[string]string, 4)
	for _, name := range []string{"Content-Type", "ETag", "Location", "Cache-Control"} {
		if values := source.Values(name); len(values) == 1 {
			out[name] = values[0]
		}
	}
	return out
}

func writeIdempotentResponse(w http.ResponseWriter, status int, headers map[string]string, body []byte) {
	for name, value := range headers {
		w.Header().Set(name, value)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// serveIdempotentCreate executes a creation and records its response in the same realm
// transaction. Nothing is sent to the caller before that transaction commits. A retry uses
// fresh DPoP/signature nonces but the same signed Idempotency-Key and request content.
// Concurrent requests with one key serialize on the claim row.
//
// Outcomes are recorded when the transaction is healthy: 2xx and handled 4xx responses (with
// their audit records, e.g. denied attempts). Server errors, and client errors produced by a
// failed statement that aborted the transaction (e.g. a unique violation mapped to 409), are not
// recorded: the claim is rolled back and the handler's response is returned as is.
func (h *Handler) serveIdempotentCreate(w http.ResponseWriter, r *http.Request, p Principal, next principalHandler) {
	if h.deps.Tx == nil || h.deps.Idempotency == nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Idempotency persistence is not configured")
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !validIdempotencyKey(keys[0]) {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Exactly one valid Idempotency-Key is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxManagementBodyBytes+1))
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusBadRequest, "invalid_request", "Failed to read request body")
		return
	}
	if len(body) > maxManagementBodyBytes {
		httpapi.WriteProblem(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "Request body exceeds 1 MiB")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))

	hash := sha256.New()
	var length [8]byte
	for _, part := range [][]byte{
		[]byte(r.Method), []byte(r.URL.EscapedPath()), []byte(r.URL.RawQuery),
		[]byte(r.Header.Get("Content-Type")), []byte(r.Header.Get("If-Match")), body,
	} {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(part)
	}
	operation := r.Method + " " + r.URL.Path
	idempotencyKey := keys[0]

	var current *bufferedManagementResponse
	var cached *oidcentity.IdempotentResponse
	err = h.deps.Tx.WithinRealm(r.Context(), p.RealmID, func(ctx context.Context) error {
		existing, err := h.deps.Idempotency.Claim(ctx, p.RealmID, p.ClientRefID, operation, idempotencyKey, hash.Sum(nil))
		if err != nil {
			return err
		}

		if existing != nil {
			cached = existing
			return nil
		}
		current = newBufferedManagementResponse()
		next(current, r.WithContext(ctx), p)
		status := current.statusCode()
		if status >= http.StatusInternalServerError {
			return errDiscardIdempotentResponse
		}
		err = h.deps.Idempotency.Complete(ctx, p.RealmID, p.ClientRefID, operation, idempotencyKey, current.snapshot(), idempotencyRetention)
		if errors.Is(err, oidcentity.ErrIdempotencyTxAborted) && status >= http.StatusBadRequest {
			return errDiscardIdempotentResponse
		}
		return err
	})
	if errors.Is(err, errDiscardIdempotentResponse) {
		writeIdempotentResponse(w, current.statusCode(), idempotentHeaders(current.header), current.body.Bytes())
		return
	}
	if errors.Is(err, oidcentity.ErrIdempotencyConflict) {
		httpapi.WriteProblem(w, r, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was already used with different request content")
		return
	}
	if err != nil {
		httpapi.WriteProblem(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "Idempotency persistence is unavailable")
		return
	}
	if cached != nil {
		writeIdempotentResponse(w, cached.StatusCode, cached.Headers, cached.Body)
		return
	}
	writeIdempotentResponse(w, current.statusCode(), idempotentHeaders(current.header), current.body.Bytes())
}

func validIdempotencyKey(key string) bool {
	if key == "" || len(key) > maxIdempotencyKeyBytes {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

func isIdempotentCreation(r *http.Request) bool {
	return r.Method == http.MethodPost && (r.URL.Path == "/api/v1/users" || r.URL.Path == "/api/v1/clients")
}
