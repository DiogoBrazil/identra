package oidc

import "testing"

func TestProfileClaimsExcludeSensitiveAndUndeclaredAttributes(t *testing.T) {
	schema := []byte(`{"attributes":[{"name":"name"},{"name":"email","sensitive":true},{"name":"registration","sensitive":true}]}`)
	values := []byte(`{"name":"Synthetic User","email":"private@example.test","registration":"test-only","role":"admin"}`)
	attrs, err := publicProfileAttributes(values, schema)
	if err != nil {
		t.Fatal(err)
	}
	if len(attrs) != 1 || attrs["name"] != "Synthetic User" {
		t.Fatalf("expected only the declared non-sensitive attribute, got %d attributes", len(attrs))
	}
}
