package telemetry

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/DiogoBrazil/identra/internal/shared/correlation"
)

// NewLogger constructs a configured slog.Logger that automatically redacts sensitive attributes.
func NewLogger(format, level string, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stdout
	}
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if correlation.IsSensitiveKey(a.Key) {
				return slog.String(a.Key, "[REDACTED]")
			}
			return a
		},
	}

	if strings.EqualFold(format, "json") {
		return slog.New(slog.NewJSONHandler(out, opts))
	}
	return slog.New(slog.NewTextHandler(out, opts))
}

// WithRequestID stores a request ID in the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return correlation.WithRequestID(ctx, id)
}

// RequestID retrieves the request ID from context, if present.
func RequestID(ctx context.Context) string {
	return correlation.RequestID(ctx)
}

// WithCorrelationID stores a correlation ID in the context.
func WithCorrelationID(ctx context.Context, id string) context.Context {
	return correlation.WithCorrelationID(ctx, id)
}

// CorrelationID retrieves the correlation ID from context, if present.
func CorrelationID(ctx context.Context) string {
	return correlation.CorrelationID(ctx)
}

// RedactMap returns a deep-sanitized copy of metadata with sensitive keys masked.
func RedactMap(in map[string]any) map[string]any {
	return correlation.RedactMap(in)
}
