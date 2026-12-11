package telemetry

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

func TestRedactMapAndLogger(t *testing.T) {
	raw := map[string]any{
		"realm":        "acme",
		"password":     "super-secret",
		"clientSecret": "sec-123",
		"nested": map[string]any{
			"access_token": "jwt-value",
			"status":       "ok",
		},
	}

	redacted := correlation.RedactMap(raw)
	if redacted["password"] != "[REDACTED]" {
		t.Fatalf("expected password redacted, got %v", redacted["password"])
	}
	if redacted["clientSecret"] != "[REDACTED]" {
		t.Fatalf("expected clientSecret redacted, got %v", redacted["clientSecret"])
	}
	if redacted["realm"] != "acme" {
		t.Fatalf("expected non-sensitive key preserved, got %v", redacted["realm"])
	}
	nested := redacted["nested"].(map[string]any)
	if nested["access_token"] != "[REDACTED]" {
		t.Fatalf("expected nested access_token redacted, got %v", nested["access_token"])
	}
	if nested["status"] != "ok" {
		t.Fatalf("expected nested non-sensitive key preserved, got %v", nested["status"])
	}

	var buf bytes.Buffer
	logger := NewLogger("json", "info", &buf)
	logger.Info("auth", "password", "raw-pw", "realm", "acme")
	out := buf.String()
	if strings.Contains(out, "raw-pw") {
		t.Fatalf("expected secret password not present in log output: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in log output: %s", out)
	}
}

func TestContextIDs(t *testing.T) {
	ctx := context.Background()
	ctx = correlation.WithRequestID(ctx, "req-1")
	ctx = correlation.WithCorrelationID(ctx, "corr-1")
	if correlation.RequestID(ctx) != "req-1" || correlation.CorrelationID(ctx) != "corr-1" {
		t.Fatalf("unexpected context IDs: req=%q corr=%q", correlation.RequestID(ctx), correlation.CorrelationID(ctx))
	}
}
