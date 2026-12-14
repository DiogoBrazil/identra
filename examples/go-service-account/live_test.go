package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"example.com/identra-examples/go-service-account/identra"
)

// TestLive runs against a real Identra configured in .env (see README). It is skipped unless
// IDENTRA_LIVE=1, so `go test ./...` stays offline.
//
//	IDENTRA_LIVE=1 go test -run TestLive -v .
func TestLive(t *testing.T) {
	if os.Getenv("IDENTRA_LIVE") != "1" {
		t.Skip("set IDENTRA_LIVE=1 to run against the Identra configured in .env")
	}
	loadDotEnv(".env")
	c, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	token, err := c.AccessToken(ctx)
	if err != nil {
		t.Fatalf("client_credentials: %v", err)
	}

	// Introspection resolves USER access tokens only (issued to the caller or with the caller in
	// aud). A service account token, even the caller's own, is reported inactive, like any
	// unknown value. See README, "Introspecção".
	for _, tok := range []string{token, "not-a-token"} {
		info, err := c.Introspect(ctx, tok)
		if err != nil || info["active"] != false || len(info) != 1 {
			t.Fatalf("introspect: want {\"active\":false}, got %v %v", err, info)
		}
	}

	var page struct {
		Items []map[string]any `json:"items"`
	}
	if _, err := c.Call(ctx, identra.Request{Method: "GET", Path: "/users", Query: map[string][]string{"limit": {"5"}}}, &page); err != nil {
		t.Fatalf("list users: %v", err)
	}

	// Create, replay with the same Idempotency-Key, update with If-Match.
	key := fmt.Sprintf("live-test-%d", time.Now().UnixNano())
	email := fmt.Sprintf("live-%d@example.com", time.Now().UnixNano())
	body := map[string]any{"attributes": map[string]any{"email": email, "full_name": "Teste Automatizado"}, "email_verified": true}
	var created, replayed struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
	}
	if _, err := c.Call(ctx, identra.Request{Method: "POST", Path: "/users", Body: body, IdempotencyKey: key}, &created); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := c.Call(ctx, identra.Request{Method: "POST", Path: "/users", Body: body, IdempotencyKey: key}, &replayed); err != nil || replayed.ID != created.ID {
		t.Fatalf("idempotent replay: %v (%s != %s)", err, replayed.ID, created.ID)
	}
	other := map[string]any{"attributes": map[string]any{"email": "other-" + email, "full_name": "X"}}
	_, err = c.Call(ctx, identra.Request{Method: "POST", Path: "/users", Body: other, IdempotencyKey: key}, nil)
	var p *identra.Problem
	if !errors.As(err, &p) || p.Status != 409 {
		t.Fatalf("same key with another body: want 409, got %v", err)
	}
	patch := map[string]any{"attributes": map[string]any{"full_name": "Teste Atualizado"}}
	if _, err := c.Call(ctx, identra.Request{Method: "PATCH", Path: "/users/" + created.ID, Body: patch, IfMatch: fmt.Sprintf(`"%d"`, created.Version)}, nil); err != nil {
		t.Fatalf("update: %v", err)
	}
	_, err = c.Call(ctx, identra.Request{Method: "PATCH", Path: "/users/" + created.ID, Body: patch, IfMatch: fmt.Sprintf(`"%d"`, created.Version)}, nil)
	if !errors.As(err, &p) || p.Status != 412 {
		t.Fatalf("stale If-Match: want 412, got %v", err)
	}
	if _, err := c.Call(ctx, identra.Request{Method: "DELETE", Path: "/users/" + created.ID, IfMatch: fmt.Sprintf(`"%d"`, created.Version+1)}, nil); err != nil {
		t.Fatalf("delete: %v", err)
	}
}
