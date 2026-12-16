// Package topology exercises a running production-like deployment (deploy/caddy): Caddy with
// its local CA in front of two Identra instances reached over verified HTTPS. Every request
// goes through the proxy with certificate verification on: clients trust only the exported
// Caddy root (SSL_CERT_FILE); nothing disables TLS checks. Run with `make topology-up` and
// `make topology-test`. The test provisions a fresh realm through the admin API and writes
// the reference application's configuration (api-to-test) under TOPOLOGY_OUT.
package topology

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

const (
	ssoOrigin    = "https://sso.identra.test:8443"
	adminOrigin  = "https://admin.identra.test:8443"
	portalOrigin = "https://portal.identra.test:8443"
	apiOrigin    = "https://api.identra.test:8443"
)

// newClient resolves *.identra.test to the published Caddy port and otherwise behaves like any
// HTTPS client: the certificate chain and name are verified against the trusted roots.
func newClient(t *testing.T, roots *x509.CertPool) *http.Client {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil && strings.HasSuffix(host, ".identra.test") {
				addr = net.JoinHostPort("127.0.0.1", port)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2: true,
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport:     transport,
		Jar:           jar,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type response struct {
	status int
	header http.Header
	body   []byte
	proto  string
}

func send(t *testing.T, c *http.Client, req *http.Request) response {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: body, proto: resp.Proto}
}

type admin struct {
	t    *testing.T
	c    *http.Client
	csrf string
}

func (a *admin) call(method, path string, in, out any, want int) {
	a.t.Helper()
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			a.t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, adminOrigin+path, body)
	if err != nil {
		a.t.Fatal(err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.csrf != "" {
		req.Header.Set("X-CSRF-Token", a.csrf)
	}
	resp := send(a.t, a.c, req)
	if resp.status != want {
		a.t.Fatalf("%s %s: %d %s", method, path, resp.status, resp.body)
	}
	if out != nil {
		if err := json.Unmarshal(resp.body, out); err != nil {
			a.t.Fatal(err)
		}
	}
}

type keyPair struct {
	kid  string
	priv *ecdsa.PrivateKey
}

func newKey(t *testing.T, kid string) keyPair {
	t.Helper()
	priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{kid: kid, priv: priv}
}

func writeKey(t *testing.T, dir, name string, k keyPair) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	// Throwaway test keys, mounted read-only into the nonroot api-to-test container.
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

type serviceAccount struct {
	clientID string
	auth     keyPair
	http     keyPair
}

type fixture struct {
	realmID       string
	realmSlug     string
	issuer        string
	reader        serviceAccount
	writer        serviceAccount
	loginEmail    string
	loginPassword string
	userID        string
}

func provision(t *testing.T, c *http.Client, adminEmail, adminPassword, out string) fixture {
	t.Helper()
	a := &admin{t: t, c: c}
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	a.call(http.MethodPost, "/api/v1/admin/auth/login", map[string]string{"email": adminEmail, "password": adminPassword}, &login, http.StatusOK)
	a.csrf = login.CSRF

	suffix := uuid.NewV4().String()[:8]
	var realm struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
	}
	a.call(http.MethodPost, "/api/v1/admin/realms", map[string]any{"slug": "topology-" + suffix, "display_name": "Topology " + suffix}, &realm, http.StatusCreated)
	base := "/api/v1/admin/realms/" + realm.ID

	var draft struct {
		Version int `json:"version_number"`
	}
	a.call(http.MethodPost, base+"/user-schema/drafts", map[string]any{"attributes": []map[string]any{
		{"name": "email", "label": "E-mail", "type": "email", "required": true, "unique": true, "login_identifier": true, "visible_to_user": true},
		{"name": "full_name", "label": "Nome", "type": "string", "visible_to_user": true},
	}}, &draft, http.StatusCreated)
	a.call(http.MethodPost, fmt.Sprintf("%s/user-schema/drafts/%d/publish", base, draft.Version), nil, nil, http.StatusOK)

	f := fixture{realmID: realm.ID, realmSlug: realm.Slug, issuer: ssoOrigin + "/realms/" + realm.Slug}
	f.loginEmail = "maria-" + suffix + "@topology.test"
	f.loginPassword = "Topology-" + hex.EncodeToString([]byte(suffix)) + "-Pass!"
	var user struct {
		ID string `json:"id"`
	}
	a.call(http.MethodPost, base+"/users", map[string]any{
		"attributes": map[string]any{"email": f.loginEmail, "full_name": "Maria Topology"}, "password": f.loginPassword, "email_verified": true,
	}, &user, http.StatusCreated)
	f.userID = user.ID

	a.call(http.MethodPost, base+"/clients", map[string]any{
		"client_id": "portal-web", "name": "Portal (api-to-test SPA)", "client_type": "public",
		"redirect_uris":             []string{portalOrigin + "/callback"},
		"post_logout_redirect_uris": []string{portalOrigin + "/login"},
		"allowed_origins":           []string{portalOrigin},
		"audiences":                 []string{"api-to-test"},
		"allowed_scopes":            []string{"openid", "profile", "email", "offline_access"},
	}, nil, http.StatusCreated)

	keysDir := filepath.Join(out, "keys")
	if err := os.MkdirAll(keysDir, 0o755); err != nil {
		t.Fatal(err)
	}
	newServiceAccount := func(clientID, permission string) serviceAccount {
		var created struct {
			Client struct {
				ID string `json:"id"`
			} `json:"client"`
		}
		a.call(http.MethodPost, base+"/clients", map[string]any{
			"client_id": clientID, "name": clientID, "client_type": "confidential",
			"settings": map[string]any{
				"access_token_ttl_seconds": 300, "id_token_ttl_seconds": 300, "refresh_token_ttl_seconds": 604800,
				"require_consent": true, "service_account": map[string]any{"enabled": true, "permissions": []string{permission}},
			},
		}, &created, http.StatusCreated)
		sa := serviceAccount{clientID: clientID, auth: newKey(t, clientID+"-auth-1"), http: newKey(t, clientID+"-http-1")}
		for purpose, k := range map[string]keyPair{"client_auth": sa.auth, "http_signature": sa.http} {
			a.call(http.MethodPost, base+"/clients/"+created.Client.ID+"/keys", map[string]any{
				"purpose": purpose, "kid": k.kid, "public_jwk": fakes.PublicJWKBytes(&k.priv.PublicKey, k.kid),
			}, nil, http.StatusCreated)
		}
		writeKey(t, keysDir, clientID+"-auth.pem", sa.auth)
		writeKey(t, keysDir, clientID+"-http.pem", sa.http)
		return sa
	}
	f.reader = newServiceAccount("api-read", "identra:users:read")
	f.writer = newServiceAccount("api-write", "identra:users:write")

	files := map[string]string{
		// api-to-test container (deploy/caddy/compose.yml, profile app).
		"api-to-test.env": strings.Join([]string{
			"API_PORT=8080", "SQLITE_PATH=/data/api.db",
			"API_PUBLIC_BASE_URL=" + apiOrigin, "API_CORS_ALLOWED_ORIGINS=" + portalOrigin,
			"IDENTRA_BASE_URL=" + ssoOrigin, "IDENTRA_REALM=" + f.realmSlug,
			"IDENTRA_AUDIENCE=api-to-test", "IDENTRA_ALLOWED_CLIENT_IDS=portal-web",
			"IDENTRA_CLIENT_ID=api-read",
			"IDENTRA_CLIENT_AUTH_KEY_FILE=/app/keys/api-read-auth.pem", "IDENTRA_CLIENT_AUTH_KID=" + f.reader.auth.kid,
			"IDENTRA_CLIENT_HTTP_SIGNATURE_KEY_FILE=/app/keys/api-read-http.pem", "IDENTRA_CLIENT_HTTP_SIGNATURE_KID=" + f.reader.http.kid,
			"IDENTRA_NAME_ATTRIBUTE=full_name", "IDENTRA_EMAIL_ATTRIBUTE=email",
		}, "\n") + "\n",
		// SPA build (npm --prefix web run build with these variables).
		"portal.env": strings.Join([]string{
			"VITE_IDENTRA_AUTHORITY=" + f.issuer, "VITE_IDENTRA_CLIENT_ID=portal-web",
			"VITE_IDENTRA_SCOPE=\"openid profile email offline_access\"", "VITE_API_BASE_URL=" + apiOrigin,
		}, "\n") + "\n",
		// api-to-test live qualification (internal/adapters/identra/live_qualification_test.go).
		"live.env": strings.Join([]string{
			"IDENTRA_LIVE_QUALIFICATION=1", "IDENTRA_LIVE_ISSUER=" + f.issuer,
			"IDENTRA_LIVE_READ_CLIENT_ID=api-read", "IDENTRA_LIVE_READ_AUTH_KID=" + f.reader.auth.kid, "IDENTRA_LIVE_READ_HTTP_KID=" + f.reader.http.kid,
			"IDENTRA_LIVE_READ_AUTH_KEY_FILE=" + filepath.Join(keysDir, "api-read-auth.pem"), "IDENTRA_LIVE_READ_HTTP_KEY_FILE=" + filepath.Join(keysDir, "api-read-http.pem"),
			"IDENTRA_LIVE_WRITE_CLIENT_ID=api-write", "IDENTRA_LIVE_WRITE_AUTH_KID=" + f.writer.auth.kid, "IDENTRA_LIVE_WRITE_HTTP_KID=" + f.writer.http.kid,
			"IDENTRA_LIVE_WRITE_AUTH_KEY_FILE=" + filepath.Join(keysDir, "api-write-auth.pem"), "IDENTRA_LIVE_WRITE_HTTP_KEY_FILE=" + filepath.Join(keysDir, "api-write-http.pem"),
		}, "\n") + "\n",
		// Browser login of the provisioned user.
		"login.env": "TOPOLOGY_LOGIN_EMAIL=" + f.loginEmail + "\nTOPOLOGY_LOGIN_PASSWORD=" + f.loginPassword + "\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(out, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// managementSession obtains a DPoP-bound service account token through the proxy and signs
// management requests exactly as an external client would.
type managementSession struct {
	t      *testing.T
	c      *http.Client
	f      fixture
	sa     serviceAccount
	dpop   *ecdsa.PrivateKey
	access string
}

func newManagementSession(t *testing.T, c *http.Client, f fixture, sa serviceAccount) *managementSession {
	t.Helper()
	dpop, err := fakes.GenerateTestP256Key()
	if err != nil {
		t.Fatal(err)
	}
	m := &managementSession{t: t, c: c, f: f, sa: sa, dpop: dpop}
	tokenURL := f.issuer + "/token"
	request := func(nonce string) response {
		assertion, err := fakes.SignClientAssertion(sa.auth.priv, sa.auth.kid, sa.clientID, f.issuer, uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		proof, err := fakes.SignDPoPProof(dpop, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(url.Values{
			"grant_type": {"client_credentials"}, "client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer}, "client_assertion": {assertion},
		}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		return send(t, c, req)
	}
	resp := request("")
	if resp.status == http.StatusBadRequest && resp.header.Get("DPoP-Nonce") != "" {
		resp = request(resp.header.Get("DPoP-Nonce"))
	}
	if resp.status != http.StatusOK {
		t.Fatalf("client_credentials through the proxy: %d %s", resp.status, resp.body)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(resp.body, &tok); err != nil || tok.TokenType != "DPoP" {
		t.Fatalf("token response %s (%v)", resp.body, err)
	}
	m.access = tok.AccessToken
	return m
}

// build returns a signed management request; send it with m.c.Do, possibly more than once.
func (m *managementSession) build(method, path, body string, headers ...string) *http.Request {
	m.t.Helper()
	target := m.f.issuer + "/api/v1" + path
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		m.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	htu := target
	if i := strings.IndexByte(htu, '?'); i >= 0 {
		htu = htu[:i]
	}
	proof, err := fakes.SignDPoPProof(m.dpop, method, htu, "", httpsec.ComputeATH(m.access), uuid.NewV7().String(), time.Now())
	if err != nil {
		m.t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+m.access)
	req.Header.Set("DPoP", proof)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if err := fakes.SignManagementRequest(req, m.sa.http.priv, m.sa.http.kid); err != nil {
		m.t.Fatal(err)
	}
	return req
}

// replay re-sends an already signed request with its original headers and body.
func replay(t *testing.T, c *http.Client, original *http.Request, body string) response {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	again, err := http.NewRequest(original.Method, original.URL.String(), reader)
	if err != nil {
		t.Fatal(err)
	}
	again.Header = original.Header.Clone()
	return send(t, c, again)
}

func TestTopologyThroughCaddy(t *testing.T) {
	if os.Getenv("IDENTRA_TOPOLOGY") != "1" {
		t.Skip("set IDENTRA_TOPOLOGY=1 with the deploy/caddy topology running (make topology-up)")
	}
	out := os.Getenv("TOPOLOGY_OUT")
	adminPassword := os.Getenv("TOPOLOGY_ADMIN_PASSWORD")
	adminEmail := os.Getenv("TOPOLOGY_ADMIN_EMAIL")
	if adminEmail == "" {
		adminEmail = "admin@identra.test"
	}
	if out == "" || adminPassword == "" {
		t.Fatal("TOPOLOGY_OUT and TOPOLOGY_ADMIN_PASSWORD are required")
	}
	rootPEM, err := os.ReadFile(filepath.Join(out, "caddy-root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("invalid Caddy root certificate")
	}
	c := newClient(t, roots)

	t.Run("tls_is_verified", func(t *testing.T) {
		untrusting := newClient(t, x509.NewCertPool())
		if _, err := untrusting.Get(adminOrigin + "/admin/"); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("a client without the Caddy root reached Identra: %v", err)
		}
		req, _ := http.NewRequest(http.MethodGet, adminOrigin+"/admin/", nil)
		if resp := send(t, c, req); resp.status != http.StatusOK || resp.proto != "HTTP/2.0" {
			t.Fatalf("admin UI through Caddy: %d %s", resp.status, resp.proto)
		}
		// Internal probes (/healthz, /readyz, /metrics) must NEVER be exposed externally through Caddy,
		// while Caddy's own internal upstream health_uri (/healthz) continues verifying both backends.
		for _, origin := range []string{ssoOrigin, adminOrigin} {
			for _, probe := range []string{"/healthz", "/readyz", "/metrics"} {
				probeReq, _ := http.NewRequest(http.MethodGet, origin+probe, nil)
				if resp := send(t, c, probeReq); resp.status != http.StatusNotFound {
					t.Errorf("external %s%s returned %d, want 404", origin, probe, resp.status)
				}
			}
		}
	})

	f := provision(t, c, adminEmail, adminPassword, out)
	t.Logf("provisioned realm %s (issuer %s)", f.realmSlug, f.issuer)

	t.Run("hosts_and_discovery", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, f.issuer+"/.well-known/openid-configuration", nil)
		resp := send(t, c, req)
		var meta struct {
			Issuer        string   `json:"issuer"`
			TokenEndpoint string   `json:"token_endpoint"`
			DPoPAlgs      []string `json:"dpop_signing_alg_values_supported"`
		}
		if resp.status != http.StatusOK || json.Unmarshal(resp.body, &meta) != nil || meta.Issuer != f.issuer || meta.TokenEndpoint != f.issuer+"/token" {
			t.Fatalf("discovery through Caddy: %d %s", resp.status, resp.body)
		}
		for _, tc := range []struct {
			url    string
			status int
		}{
			{adminOrigin + "/admin/", http.StatusOK},
			{ssoOrigin + "/admin/", http.StatusNotFound},
			{adminOrigin + "/realms/" + f.realmSlug + "/.well-known/openid-configuration", http.StatusNotFound},
		} {
			req, _ := http.NewRequest(http.MethodGet, tc.url, nil)
			if resp := send(t, c, req); resp.status != tc.status {
				t.Errorf("GET %s = %d, want %d", tc.url, resp.status, tc.status)
			}
		}
	})

	reader := newManagementSession(t, c, f, f.reader)
	writer := newManagementSession(t, c, f, f.writer)

	t.Run("signed_management_requests", func(t *testing.T) {
		if resp := send(t, c, reader.build(http.MethodGet, "/users/"+f.userID, "")); resp.status != http.StatusOK || !bytes.Contains(resp.body, []byte("Maria Topology")) {
			t.Fatalf("signed read: %d %s", resp.status, resp.body)
		}
		if resp := send(t, c, reader.build(http.MethodGet, "/users?limit=5&offset=0", "")); resp.status != http.StatusOK {
			t.Fatalf("signed read with query: %d %s", resp.status, resp.body)
		}
		if resp := send(t, c, writer.build(http.MethodGet, "/users/"+f.userID, "")); resp.status != http.StatusForbidden {
			t.Fatalf("write-only account read: %d", resp.status)
		}
		key := "topology-" + uuid.NewV7().String()
		body := `{"attributes":{"email":"idem-` + key + `@topology.test","full_name":"Idem"},"email_verified":true}`
		first := send(t, c, writer.build(http.MethodPost, "/users", body, "Idempotency-Key", key))
		retry := send(t, c, writer.build(http.MethodPost, "/users", body, "Idempotency-Key", key))
		// The stored outcome is replayed as JSON (re-serialized by PostgreSQL), so compare by value.
		var firstJSON, retryJSON map[string]any
		if first.status != http.StatusCreated || retry.status != http.StatusCreated ||
			json.Unmarshal(first.body, &firstJSON) != nil || json.Unmarshal(retry.body, &retryJSON) != nil ||
			fmt.Sprint(firstJSON) != fmt.Sprint(retryJSON) {
			t.Fatalf("idempotent create through Caddy: %d %s / %d %s", first.status, first.body, retry.status, retry.body)
		}
		dup := send(t, c, writer.build(http.MethodPost, "/users", `{"attributes":{"email":"`+f.loginEmail+`"},"email_verified":true}`, "Idempotency-Key", "dup-"+key))
		if dup.status != http.StatusConflict {
			t.Fatalf("duplicate create: %d %s", dup.status, dup.body)
		}
	})

	t.Run("replay_across_instances_is_rejected", func(t *testing.T) {
		// Round robin spreads consecutive requests over both instances; each identical replay must
		// be refused by whichever instance receives it, because the replay state is shared.
		for i := range 4 {
			req := reader.build(http.MethodGet, "/users/"+f.userID, "")
			if resp := replay(t, c, req, ""); resp.status != http.StatusOK {
				t.Fatalf("round %d first delivery: %d %s", i, resp.status, resp.body)
			}
			if resp := replay(t, c, req, ""); resp.status != http.StatusUnauthorized {
				t.Fatalf("round %d replay: %d %s", i, resp.status, resp.body)
			}
		}
		key := "replay-" + uuid.NewV7().String()
		body := `{"attributes":{"email":"` + key + `@topology.test"},"email_verified":true}`
		post := writer.build(http.MethodPost, "/users", body, "Idempotency-Key", key)
		if resp := replay(t, c, post, body); resp.status != http.StatusCreated {
			t.Fatalf("signed POST: %d %s", resp.status, resp.body)
		}
		if resp := replay(t, c, post, body); resp.status != http.StatusUnauthorized {
			t.Fatalf("replayed signed POST: %d %s", resp.status, resp.body)
		}
	})

	t.Run("client_forwarding_headers_are_ignored", func(t *testing.T) {
		// Caddy replaces X-Forwarded-* with its own values, so a forged value neither breaks a
		// valid request nor changes the authority Identra verifies.
		req := reader.build(http.MethodGet, "/users/"+f.userID, "")
		req.Header.Set("X-Forwarded-Host", "evil.example")
		req.Header.Set("X-Forwarded-Proto", "http")
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		if resp := send(t, c, req); resp.status != http.StatusOK {
			t.Fatalf("request with forged forwarding headers: %d %s", resp.status, resp.body)
		}
		// A request for another authority on the same connection is not routed to Identra.
		other, _ := http.NewRequest(http.MethodGet, ssoOrigin+"/realms/"+f.realmSlug+"/.well-known/openid-configuration", nil)
		other.Host = "evil.example"
		if resp := send(t, c, other); resp.status == http.StatusOK && bytes.Contains(resp.body, []byte(f.issuer)) {
			t.Fatal("a foreign Host reached Identra and got its metadata")
		}
	})

	t.Run("ambiguous_paths_are_rejected", func(t *testing.T) {
		for _, raw := range []string{
			"/realms/" + f.realmSlug + "//.well-known/openid-configuration",
			"/realms/" + f.realmSlug + "/api%2Fv1/users",
			"/realms/" + f.realmSlug + "/api/v1/%2e%2e/users",
			"/realms/" + f.realmSlug + "/api/v1\\users",
			"/realms/" + f.realmSlug + "/./.well-known/openid-configuration",
		} {
			req, err := http.NewRequest(http.MethodGet, ssoOrigin, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.URL.Opaque = "//sso.identra.test:8443" + raw
			resp := send(t, c, req)
			if resp.status != http.StatusBadRequest {
				t.Errorf("ambiguous path %q answered %d, want 400: %s", raw, resp.status, resp.body)
			}
			t.Logf("%-60s -> %d", raw, resp.status)
		}
	})

	t.Run("concurrency_through_the_proxy", func(t *testing.T) {
		const n = 48
		requests := make([]*http.Request, n)
		for i := range requests {
			requests[i] = reader.build(http.MethodGet, "/users/"+f.userID, "")
		}
		codes := make([]int, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				resp, err := c.Do(requests[i])
				if err != nil {
					return
				}
				_ = resp.Body.Close()
				codes[i] = resp.StatusCode
			})
		}
		wg.Wait()
		for i, code := range codes {
			if code != http.StatusOK {
				t.Errorf("concurrent request %d: %d", i, code)
			}
		}
	})

	t.Run("rate_limiting_through_caddy_and_two_instances", func(t *testing.T) {
		// Provision a second user in realm 1 and a second isolated realm to test NAT/CGNAT,
		// cross-instance global PostgreSQL limits, realm isolation, client isolation, concurrency,
		// and Token Bucket gradual refill end-to-end through Caddy + 2 Identra replicas.
		a := &admin{t: t, c: newClient(t, roots)}
		var login struct {
			CSRF string `json:"csrf_token"`
		}
		a.call(http.MethodPost, "/api/v1/admin/auth/login", map[string]string{"email": adminEmail, "password": adminPassword}, &login, http.StatusOK)
		a.csrf = login.CSRF

		// Create Realm 2 with email login identifier.
		suffix2 := uuid.NewV4().String()[:8]
		var realm2 struct {
			ID   string `json:"id"`
			Slug string `json:"slug"`
		}
		a.call(http.MethodPost, "/api/v1/admin/realms", map[string]any{"slug": "topology-iso-" + suffix2, "display_name": "Isolation " + suffix2}, &realm2, http.StatusCreated)
		base2 := "/api/v1/admin/realms/" + realm2.ID
		var draft2 struct {
			Version int `json:"version_number"`
		}
		a.call(http.MethodPost, base2+"/user-schema/drafts", map[string]any{"attributes": []map[string]any{
			{"name": "email", "label": "E-mail", "type": "email", "required": true, "unique": true, "login_identifier": true, "visible_to_user": true},
		}}, &draft2, http.StatusCreated)
		a.call(http.MethodPost, fmt.Sprintf("%s/user-schema/drafts/%d/publish", base2, draft2.Version), nil, nil, http.StatusOK)

		// Create a second legitimate user (Joao) in Realm 1 sharing the exact same NAT IP.
		joaoEmail := "joao-" + suffix2 + "@topology.test"
		joaoPass := "Topology-Joao-" + suffix2 + "-Pass!"
		a.call(http.MethodPost, "/api/v1/admin/realms/"+f.realmID+"/users", map[string]any{
			"attributes": map[string]any{"email": joaoEmail, "full_name": "Joao NAT"}, "password": joaoPass, "email_verified": true,
		}, nil, http.StatusCreated)

		csrfRe := regexp.MustCompile(`name="_csrf"\s+value="([^"]+)"`)
		submitLogin := func(cli *http.Client, realmSlug, identifier, password string) response {
			t.Helper()
			loginURL := ssoOrigin + "/realms/" + realmSlug + "/login"
			getReq, _ := http.NewRequest(http.MethodGet, loginURL, nil)
			getResp := send(t, cli, getReq)
			if getResp.status != http.StatusOK {
				t.Fatalf("GET %s: %d", loginURL, getResp.status)
			}
			m := csrfRe.FindSubmatch(getResp.body)
			if len(m) != 2 {
				t.Fatalf("missing _csrf hidden field on %s", loginURL)
			}
			form := url.Values{"_csrf": {string(m[1])}, "identifier": {identifier}, "password": {password}}
			postReq, _ := http.NewRequest(http.MethodPost, loginURL, strings.NewReader(form.Encode()))
			postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return send(t, cli, postReq)
		}

		// A. Shared global PostgreSQL 19 limit across 2 Identra replicas (round_robin):
		// User A fails 5x -> 6th MUST be 429 with dynamic Retry-After >= 1 (NOT 10x!).
		attackerClient := newClient(t, roots)
		blockedEmail := "bruteforce-" + suffix2 + "@topology.test"
		for i := range 5 {
			resp := submitLogin(attackerClient, f.realmSlug, blockedEmail, "wrong-password-123456")
			if resp.status == http.StatusTooManyRequests {
				t.Fatalf("global login fail blocked prematurely at attempt %d", i+1)
			}
			if resp.status >= 500 {
				t.Fatalf("unexpected 5xx at attempt %d: %d", i+1, resp.status)
			}
		}
		resp6 := submitLogin(attackerClient, f.realmSlug, blockedEmail, "wrong-password-123456")
		if resp6.status != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 6th failure across 2 instances, got %d", resp6.status)
		}
		if ra, err := strconv.Atoi(resp6.header.Get("Retry-After")); err != nil || ra < 1 {
			t.Fatalf("expected dynamic Retry-After >= 1 on 429, got %q", resp6.header.Get("Retry-After"))
		}

		// B. NAT/CGNAT user individualization: legitimate User B (Joao) on the EXACT same NAT IP
		// succeeds immediately even while blockedEmail is rate-limited!
		legitClient := newClient(t, roots)
		joaoResp := submitLogin(legitClient, f.realmSlug, joaoEmail, joaoPass)
		if joaoResp.status != http.StatusFound && joaoResp.status != http.StatusSeeOther && joaoResp.status != http.StatusOK {
			t.Fatalf("legitimate user on shared NAT IP unexpectedly blocked: %d", joaoResp.status)
		}
		if joaoResp.status == http.StatusTooManyRequests {
			t.Fatal("NAT false block: legitimate user got 429 after another user failed on same IP")
		}

		// C. Realm isolation: the exact same identifier `blockedEmail` blocked in Realm 1 has a fresh
		// 5-attempt budget in Realm 2 from the same NAT IP!
		realm2Client := newClient(t, roots)
		for i := range 5 {
			r2 := submitLogin(realm2Client, realm2.Slug, blockedEmail, "wrong-password-123456")
			if r2.status == http.StatusTooManyRequests {
				t.Fatalf("realm isolation violated: Realm 2 blocked at attempt %d due to Realm 1 state", i+1)
			}
		}
		if r2Blocked := submitLogin(realm2Client, realm2.Slug, blockedEmail, "wrong-password-123456"); r2Blocked.status != http.StatusTooManyRequests {
			t.Fatalf("expected Realm 2 to independently block on 6th attempt, got %d", r2Blocked.status)
		}

		// D. Concurrent brute-force across 2 Identra replicas: 10 concurrent failures on a fresh
		// identifier -> exactly 5 reach verification, 5 return 429 with Retry-After >= 1, 0 5xx.
		concEmail := "concurrent-" + suffix2 + "@topology.test"
		var concOK, conc429, conc5xx atomic.Int64
		var concWG sync.WaitGroup
		concStart := make(chan struct{})
		for range 10 {
			concClient := newClient(t, roots)
			// Fetch CSRF token before barrier so all 10 POSTs hit Caddy simultaneously.
			loginURL := ssoOrigin + "/realms/" + f.realmSlug + "/login"
			getReq, _ := http.NewRequest(http.MethodGet, loginURL, nil)
			getResp := send(t, concClient, getReq)
			m := csrfRe.FindSubmatch(getResp.body)
			if len(m) != 2 {
				t.Fatal("missing _csrf for concurrent test")
			}
			csrfVal := string(m[1])
			concWG.Go(func() {
				<-concStart
				form := url.Values{"_csrf": {csrfVal}, "identifier": {concEmail}, "password": {"wrong-pass-123456"}}
				postReq, _ := http.NewRequest(http.MethodPost, loginURL, strings.NewReader(form.Encode()))
				postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				resp, err := concClient.Do(postReq)
				if err != nil {
					conc5xx.Add(1)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				switch {
				case resp.StatusCode == http.StatusTooManyRequests:
					conc429.Add(1)
				case resp.StatusCode >= 500:
					conc5xx.Add(1)
				default:
					concOK.Add(1)
				}
			})
		}
		close(concStart)
		concWG.Wait()
		if conc5xx.Load() != 0 || concOK.Load() != 5 || conc429.Load() != 5 {
			t.Fatalf("concurrent cross-instance login limit: want 5 verified / 5 429 / 0 5xx, got %d / %d / %d",
				concOK.Load(), conc429.Load(), conc5xx.Load())
		}

		// E. Client isolation on shared NAT IP & gradual Token Bucket refill on POST /token:
		// PolicyOIDCToken has DimClient burst=100, rate=20/s (200 burst across 2 instances) and
		// DimIPPrefix burst=300, rate=50/s (600 burst across 2 instances).
		// Burst `writer` past its client budget (260 parallel requests) while staying well under IP cap,
		// confirm `writer` hits 429 + Retry-After >= 1, confirm `reader` on same IP immediately gets 200 OK,
		// then wait 1s and confirm `writer` recovers tokens gradually via Token Bucket refill.
		tokenURL := f.issuer + "/token"
		issueClientToken := func(cli *http.Client, sa serviceAccount, dpopKey *ecdsa.PrivateKey, nonce string) (int, string, string) {
			assertion, err := fakes.SignClientAssertion(sa.auth.priv, sa.auth.kid, sa.clientID, f.issuer, uuid.NewV7().String(), time.Now())
			if err != nil {
				return 500, "", ""
			}
			proof, err := fakes.SignDPoPProof(dpopKey, http.MethodPost, tokenURL, nonce, "", uuid.NewV7().String(), time.Now())
			if err != nil {
				return 500, "", ""
			}
			req, _ := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(url.Values{
				"grant_type": {"client_credentials"}, "client_assertion_type": {httpsec.ClientAssertionTypeJWTBearer}, "client_assertion": {assertion},
			}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", proof)
			resp, err := cli.Do(req)
			if err != nil {
				return 500, "", ""
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode, resp.Header.Get("Retry-After"), resp.Header.Get("DPoP-Nonce")
		}
		writerDPoP, err := fakes.GenerateTestP256Key()
		if err != nil {
			t.Fatal(err)
		}
		readerDPoP, err := fakes.GenerateTestP256Key()
		if err != nil {
			t.Fatal(err)
		}
		// Prime a valid DPoP nonce for writer and reader.
		_, _, writerNonce := issueClientToken(c, f.writer, writerDPoP, "")
		_, _, readerNonce := issueClientToken(c, f.reader, readerDPoP, "")

		var writer429, writer200, writer5xx atomic.Int64
		var sawRetryAfter atomic.Bool
		var tokWG sync.WaitGroup
		const burstN = 280
		sem := make(chan struct{}, 24)
		for range burstN {
			sem <- struct{}{}
			tokWG.Go(func() {
				defer func() { <-sem }()
				st, ra, _ := issueClientToken(c, f.writer, writerDPoP, writerNonce)
				switch st {
				case http.StatusTooManyRequests:
					writer429.Add(1)
					if n, err := strconv.Atoi(ra); err == nil && n >= 1 {
						sawRetryAfter.Store(true)
					}
				case http.StatusOK:
					writer200.Add(1)
				default:
					if st >= 500 {
						writer5xx.Add(1)
					}
				}
			})
		}
		tokWG.Wait()
		if writer5xx.Load() != 0 {
			t.Fatalf("writer /token burst triggered %d 5xx responses", writer5xx.Load())
		}
		if writer429.Load() == 0 || !sawRetryAfter.Load() {
			t.Fatalf("expected writer to hit 429 with Retry-After >= 1 on DimClient, got 200=%d 429=%d", writer200.Load(), writer429.Load())
		}

		// Immediately while writer is throttled, reader (distinct client_id on SAME IP) MUST succeed!
		readerStatus, _, readerNonce2 := issueClientToken(c, f.reader, readerDPoP, readerNonce)
		if readerStatus == http.StatusBadRequest && readerNonce2 != "" {
			readerStatus, _, _ = issueClientToken(c, f.reader, readerDPoP, readerNonce2)
		}
		if readerStatus != http.StatusOK {
			t.Fatalf("client isolation violated on shared NAT IP: reader got %d while writer was throttled", readerStatus)
		}

		// Token Bucket gradual refill: after 1s (rate=20/s per instance), writer MUST recover immediately!
		time.Sleep(1 * time.Second)
		recoveredStatus, _, writerNonce2 := issueClientToken(c, f.writer, writerDPoP, writerNonce)
		if recoveredStatus == http.StatusBadRequest && writerNonce2 != "" {
			recoveredStatus, _, _ = issueClientToken(c, f.writer, writerDPoP, writerNonce2)
		}
		if recoveredStatus != http.StatusOK {
			t.Fatalf("Token Bucket did not refill gradually after 1s: writer got %d", recoveredStatus)
		}
	})

	if os.Getenv("TOPOLOGY_FAILOVER") == "1" {
		t.Run("failover_without_resending", func(t *testing.T) {
			compose := func(args ...string) {
				cmd := exec.Command("docker", append([]string{"compose", "-f", "../../deploy/caddy/compose.yml"}, args...)...)
				if outb, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("docker compose %v: %v %s", args, err, outb)
				}
			}
			compose("stop", "identra-2")
			t.Cleanup(func() { compose("start", "identra-2") })
			for i := range 12 {
				key := "failover-" + uuid.NewV7().String()
				resp := send(t, c, writer.build(http.MethodPost, "/users", `{"attributes":{"email":"`+key+`@topology.test"},"email_verified":true}`, "Idempotency-Key", key))
				if resp.status != http.StatusCreated {
					t.Fatalf("request %d with one instance down: %d %s", i, resp.status, resp.body)
				}
			}
		})
	}
}
