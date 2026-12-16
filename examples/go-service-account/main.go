// Command identra-sa is a service account (machine-to-machine client) of Identra: it generates its
// keys, obtains a DPoP-bound token with client_credentials + private_key_jwt and calls the realm
// management API with HTTP Message Signatures.
//
//	go run . keygen                       # creates the keys and prints the public JWKs to register
//	go run . token                        # obtains a token and prints its claims
//	go run . users list
//	go run . users get <user_id>
//	go run . users create --email ana@example.com --name "Ana Souza"
//	go run . users update <user_id> --name "Ana S. Souza"
//	go run . introspect <access_token>    # RFC 7662, as the confidential client configured in .env
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"example.com/identra-examples/go-service-account/identra"
)

func main() {
	loadDotEnv(".env")
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: identra-sa keygen | token | users list|get|create|update | introspect <token>")
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:])
	case "token":
		c, err := newClient()
		if err != nil {
			return err
		}
		token, err := c.AccessToken(ctx)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"access_token_claims": jwtClaims(token)})
	case "users":
		return users(ctx, args[1:])
	case "introspect":
		if len(args) != 2 {
			return errors.New("usage: identra-sa introspect <access_token>")
		}
		c, err := newClient()
		if err != nil {
			return err
		}
		res, err := c.Introspect(ctx, args[1])
		if err != nil {
			return err
		}
		return printJSON(res)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// #region keygen
// keygen creates the two keys a service account registers in the console, as PKCS#8 PEM files
// readable only by the owner, and prints their public JWKs. The private keys never leave this
// machine; the DPoP key is not created here because it is generated in memory at each start.
func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	dir := fs.String("dir", "secrets", "directory for the private keys")
	prefix := fs.String("kid-prefix", "acme-sync", "prefix of the key ids")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	stamp := time.Now().UTC().Format("2006-01")
	for _, purpose := range []string{"client_auth", "http_signature"} {
		path := filepath.Join(*dir, purpose+".pem")
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists: remove it to generate a new key (rotation)", path)
		}
		key, err := identra.GenerateKey()
		if err != nil {
			return err
		}
		pemBytes, err := identra.EncodePrivateKeyPEM(key)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
			return err
		}
		kid := fmt.Sprintf("%s-%s-%s", *prefix, strings.ReplaceAll(purpose, "_", "-"), stamp)
		jwk, _ := json.Marshal(identra.JWKOf(&key.PublicKey, kid))
		fmt.Printf("# %s -> %s (private, keep it secret)\n# kid: %s\n%s\n\n", purpose, path, kid, jwk)
	}
	fmt.Println("Register each JWK in the console (Aplicações > Gerenciar credenciais) with its purpose,")
	fmt.Println("then set the kids in .env (IDENTRA_CLIENT_AUTH_KID and IDENTRA_HTTP_SIGNATURE_KID).")
	return nil
}

// #endregion keygen

func users(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: identra-sa users list|get|create|update")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("list", flag.ContinueOnError)
		limit := fs.Int("limit", 20, "page size")
		offset := fs.Int("offset", 0, "page offset")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		// #region list
		var page struct {
			Items []map[string]any `json:"items"`
		}
		_, err := c.Call(ctx, identra.Request{
			Method: "GET",
			Path:   "/users",
			Query:  url.Values{"limit": {strconv.Itoa(*limit)}, "offset": {strconv.Itoa(*offset)}},
		}, &page)
		// #endregion list
		if err != nil {
			return err
		}
		return printJSON(page)
	case "get":
		if len(args) != 2 {
			return errors.New("usage: identra-sa users get <user_id>")
		}
		var user map[string]any
		h, err := c.Call(ctx, identra.Request{Method: "GET", Path: "/users/" + url.PathEscape(args[1])}, &user)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "ETag:", h.Get("ETag"))
		return printJSON(user)
	case "create":
		fs := flag.NewFlagSet("create", flag.ContinueOnError)
		email := fs.String("email", "", "e-mail")
		name := fs.String("name", "", "full name")
		password := fs.String("password", "", "initial password (optional)")
		verified := fs.Bool("email-verified", false, "mark the e-mail as verified")
		key := fs.String("idempotency-key", "", "reuse the same key when retrying (default: random)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *key == "" {
			*key = identra.RandomID()
		}
		// #region create
		body := map[string]any{
			"attributes":     map[string]any{"email": *email, "full_name": *name},
			"email_verified": *verified,
		}
		if *password != "" {
			body["password"] = *password
		}
		var created map[string]any
		_, err := c.Call(ctx, identra.Request{
			Method:         "POST",
			Path:           "/users",
			Body:           body,
			IdempotencyKey: *key, // same key + same body on a retry = the original 201, not a duplicate
		}, &created)
		// #endregion create
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Idempotency-Key:", *key)
		return printJSON(created)
	case "update":
		fs := flag.NewFlagSet("update", flag.ContinueOnError)
		name := fs.String("name", "", "new full name")
		if len(args) < 2 {
			return errors.New("usage: identra-sa users update <user_id> --name ...")
		}
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		id := url.PathEscape(args[1])
		// #region update
		// Read the current version first: PATCH requires If-Match (optimistic locking).
		var current struct {
			Version int `json:"version"`
		}
		if _, err := c.Call(ctx, identra.Request{Method: "GET", Path: "/users/" + id}, &current); err != nil {
			return err
		}
		var updated map[string]any
		_, err := c.Call(ctx, identra.Request{
			Method:  "PATCH",
			Path:    "/users/" + id,
			IfMatch: strconv.Quote(strconv.Itoa(current.Version)),
			Body:    map[string]any{"attributes": map[string]any{"full_name": *name}},
		}, &updated)
		// #endregion update
		if err != nil {
			return err
		}
		return printJSON(updated)
	default:
		return fmt.Errorf("unknown users command %q", args[0])
	}
}

// #region config
func newClient() (*identra.Client, error) {
	cfg := identra.Config{
		Issuer:     os.Getenv("IDENTRA_ISSUER"),
		ClientID:   os.Getenv("IDENTRA_CLIENT_ID"),
		AuthKID:    os.Getenv("IDENTRA_CLIENT_AUTH_KID"),
		SigningKID: os.Getenv("IDENTRA_HTTP_SIGNATURE_KID"),
		Scope:      os.Getenv("IDENTRA_SCOPE"),
	}
	var err error
	if cfg.AuthKey, err = identra.LoadPrivateKey(os.Getenv("IDENTRA_CLIENT_AUTH_KEY_FILE")); err != nil {
		return nil, fmt.Errorf("client_auth key: %w", err)
	}
	if path := os.Getenv("IDENTRA_HTTP_SIGNATURE_KEY_FILE"); path != "" {
		if cfg.SigningKey, err = identra.LoadPrivateKey(path); err != nil {
			return nil, fmt.Errorf("http_signature key: %w", err)
		}
	}
	return identra.New(cfg)
}

// #endregion config

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// jwtClaims decodes (without verifying) the payload of a JWT, for display only.
func jwtClaims(token string) any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "opaque token"
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	_ = json.Unmarshal(raw, &claims)
	return claims
}

// loadDotEnv sets variables from a simple KEY=VALUE file, without overriding the environment.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
}
