package bootstrap

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
)

type fakeBootstrapper struct {
	calls    int
	email    string
	password string
	err      error
}

func (f *fakeBootstrapper) BootstrapGlobalAdmin(_ context.Context, email, password string) (adminentity.Administrator, error) {
	f.calls++
	f.email, f.password = email, password
	if f.err != nil {
		return adminentity.Administrator{}, f.err
	}
	return adminentity.Administrator{ID: uuid.New(), Email: email}, nil
}

func TestEnsureBootstrapAdmin(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	strong := "a-strong-admin-passphrase-123"

	tests := []struct {
		name      string
		env       map[string]string
		svcErr    error
		wantErr   bool
		wantCalls int
	}{
		{name: "not configured is a no-op", wantCalls: 0},
		{name: "creates admin", env: map[string]string{"ADMIN_EMAIL": "root@example.com", "ADMIN_PASSWORD": strong}, wantCalls: 1},
		{name: "existing admin is skipped", env: map[string]string{"ADMIN_EMAIL": "root@example.com", "ADMIN_PASSWORD": strong}, svcErr: adminentity.ErrBootstrapAlreadyDone, wantCalls: 1},
		{name: "weak password aborts", env: map[string]string{"ADMIN_EMAIL": "root@example.com", "ADMIN_PASSWORD": "short"}, svcErr: adminentity.ErrWeakPassword, wantErr: true, wantCalls: 1},
		{name: "other error aborts", env: map[string]string{"ADMIN_EMAIL": "root@example.com", "ADMIN_PASSWORD": strong}, svcErr: errors.New("db down"), wantErr: true, wantCalls: 1},
		{name: "email without password aborts", env: map[string]string{"ADMIN_EMAIL": "root@example.com"}, wantErr: true},
		{name: "password without email aborts", env: map[string]string{"ADMIN_PASSWORD": strong}, wantErr: true},
		{name: "unreadable password file aborts", env: map[string]string{"ADMIN_EMAIL": "root@example.com", "ADMIN_PASSWORD_FILE": "/nonexistent/admin_pw"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, k := range []string{"ADMIN_EMAIL", "ADMIN_PASSWORD", "ADMIN_PASSWORD_FILE"} {
				t.Setenv(k, tt.env[k])
			}
			svc := &fakeBootstrapper{err: tt.svcErr}
			err := EnsureBootstrapAdmin(context.Background(), svc, logger)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if svc.calls != tt.wantCalls {
				t.Fatalf("calls = %d, want %d", svc.calls, tt.wantCalls)
			}
		})
	}
}

func TestEnsureBootstrapAdminPasswordFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin_pw")
	if err := os.WriteFile(path, []byte("file-based-admin-passphrase-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMIN_EMAIL", "root@example.com")
	t.Setenv("ADMIN_PASSWORD", "ignored-when-file-is-set-123")
	t.Setenv("ADMIN_PASSWORD_FILE", path)

	svc := &fakeBootstrapper{}
	if err := EnsureBootstrapAdmin(context.Background(), svc, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	if svc.password != "file-based-admin-passphrase-1" {
		t.Fatalf("password = %q, want trimmed file content", svc.password)
	}
}
