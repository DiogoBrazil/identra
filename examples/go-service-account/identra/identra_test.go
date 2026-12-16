package identra

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// parseJWS checks the ES256 signature with pub and returns header and claims.
func parseJWS(t *testing.T, jws string, pub *ecdsa.PublicKey) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", jws)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := VerifyES256(pub, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var h, c map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(hb, &h)
	_ = json.Unmarshal(cb, &c)
	return h, c
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestClientAssertionHasExactlyWhatIdentraAccepts(t *testing.T) {
	key := mustKey(t)
	now := time.Unix(1_800_000_000, 0)
	jws, err := ClientAssertion(key, "kid-1", "acme-sync", "https://sso.example.com/realms/acme", now)
	if err != nil {
		t.Fatal(err)
	}
	h, c := parseJWS(t, jws, &key.PublicKey)
	if got := keysOf(h); !slices.Equal(got, []string{"alg", "kid", "typ"}) || h["typ"] != "client-authentication+jwt" || h["kid"] != "kid-1" {
		t.Fatalf("header %v", h)
	}
	if got := keysOf(c); !slices.Equal(got, []string{"aud", "exp", "iat", "iss", "jti", "sub"}) {
		t.Fatalf("claims %v", got)
	}
	if c["iss"] != "acme-sync" || c["sub"] != "acme-sync" || c["aud"] != "https://sso.example.com/realms/acme" {
		t.Fatalf("claims %v", c)
	}
	if exp, iat := c["exp"].(float64), c["iat"].(float64); exp-iat > 60 || iat != float64(now.Unix()) {
		t.Fatalf("lifetime %v..%v", iat, exp)
	}
}

func TestDPoPProofEmbedsOnlyThePublicKey(t *testing.T) {
	key := mustKey(t)
	jws, err := DPoPProof(key, "POST", "https://sso.example.com/realms/acme/token", "n-1", "at-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h, c := parseJWS(t, jws, &key.PublicKey)
	if !slices.Equal(keysOf(h), []string{"alg", "jwk", "typ"}) || h["typ"] != "dpop+jwt" {
		t.Fatalf("header %v", h)
	}
	if jwk := h["jwk"].(map[string]any); !slices.Equal(keysOf(jwk), []string{"crv", "kty", "x", "y"}) {
		t.Fatalf("jwk %v", jwk)
	}
	if !slices.Equal(keysOf(c), []string{"ath", "htm", "htu", "iat", "jti", "nonce"}) || c["ath"] != AccessTokenHash("at-1") {
		t.Fatalf("claims %v", c)
	}
}

func TestContentDigestMatchesRFC9530Example(t *testing.T) {
	// RFC 9530, section 2: the content {"hello": "world"}.
	if got := ContentDigest([]byte(`{"hello": "world"}`)); got != "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:" {
		t.Fatalf("got %s", got)
	}
}

func TestSignatureBaseFormat(t *testing.T) {
	req := httptest.NewRequest("PATCH", "https://SSO.example.com:8443/realms/acme/api/v1/users/u-1?x=1", nil)
	req.Header.Set("Authorization", "DPoP at")
	req.Header.Set("DPoP", "proof")
	req.Header.Set("If-Match", `"3"`)
	base, err := signatureBase(req, []string{"@method", "@scheme", "@authority", "@path", "@query", "authorization", "dpop", "if-match"}, `("@method");created=1`)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`"@method": PATCH`,
		`"@scheme": https`,
		`"@authority": sso.example.com:8443`,
		`"@path": /realms/acme/api/v1/users/u-1`,
		`"@query": ?x=1`,
		`"authorization": DPoP at`,
		`"dpop": proof`,
		`"if-match": "3"`,
		`"@signature-params": ("@method");created=1`,
	}, "\n")
	if base != want {
		t.Fatalf("base:\n%s\nwant:\n%s", base, want)
	}
}

func TestNewRefusesReusedKeys(t *testing.T) {
	k := mustKey(t)
	if _, err := New(Config{Issuer: "https://x", ClientID: "c", AuthKey: k, AuthKID: "a", SigningKey: k, SigningKID: "s"}); err == nil {
		t.Fatal("expected an error when client_auth and http_signature share a key")
	}
}

// fakeIdentra imitates the parts of Identra this client talks to, with the same strictness:
// a mandatory DPoP nonce on /token, single-use jti, and RFC 9421 verification on /api/v1.
type fakeIdentra struct {
	t       *testing.T
	srv     *httptest.Server
	authKey *ecdsa.PublicKey
	sigKey  *ecdsa.PublicKey
	mu      sync.Mutex
	jtis    map[string]bool
	tokens  int
	lastJKT string
}

func newFakeIdentra(t *testing.T, authKey, sigKey *ecdsa.PublicKey) *fakeIdentra {
	f := &fakeIdentra{t: t, authKey: authKey, sigKey: sigKey, jtis: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /realms/acme/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		iss := f.srv.URL + "/realms/acme"
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "token_endpoint": iss + "/token"})
	})
	mux.HandleFunc("POST /realms/acme/token", f.token)
	mux.HandleFunc("GET /realms/acme/api/v1/users", f.management)
	mux.HandleFunc("POST /realms/acme/api/v1/users", f.management)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdentra) once(jti string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.jtis[jti] {
		return false
	}
	f.jtis[jti] = true
	return true
}

func (f *fakeIdentra) proofKey(proof string) (*ecdsa.PublicKey, map[string]any) {
	parts := strings.Split(proof, ".")
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h struct{ JWK PublicJWK }
	_ = json.Unmarshal(hb, &h)
	x, _ := base64.RawURLEncoding.DecodeString(h.JWK.X)
	y, _ := base64.RawURLEncoding.DecodeString(h.JWK.Y)
	pub, err := parseUncompressed(append(append([]byte{4}, x...), y...))
	if err != nil {
		f.t.Fatalf("proof jwk: %v", err)
	}
	_, claims := parseJWS(f.t, proof, pub)
	return pub, claims
}

func (f *fakeIdentra) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	pub, proof := f.proofKey(r.Header.Get("DPoP"))
	if proof["nonce"] != "server-nonce" {
		w.Header().Set("DPoP-Nonce", "server-nonce")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"use_dpop_nonce","error_description":"fresh DPoP nonce is required"}`)
		return
	}
	_, a := parseJWS(f.t, r.PostForm.Get("client_assertion"), f.authKey)
	if !f.once(a["jti"].(string)) || !f.once(proof["jti"].(string)) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
		return
	}
	if r.PostForm.Get("grant_type") != "client_credentials" || a["aud"] != f.srv.URL+"/realms/acme" || proof["htu"] != f.srv.URL+"/realms/acme/token" {
		f.t.Errorf("bad token request: %v %v", r.PostForm, a)
	}
	f.mu.Lock()
	f.tokens++
	f.lastJKT = Thumbprint(pub)
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-1", "token_type": "DPoP", "expires_in": 300})
}

var sigInputRe = regexp.MustCompile(`^sig1=\(([^)]*)\);created=(\d+);expires=(\d+);nonce="[^"]+";keyid="sig-kid";alg="ecdsa-p256-sha256";tag="identra-management"$`)

func (f *fakeIdentra) management(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "DPoP at-1" {
		f.t.Errorf("authorization %q", r.Header.Get("Authorization"))
	}
	pub, proof := f.proofKey(r.Header.Get("DPoP"))
	if Thumbprint(pub) != f.lastJKT || proof["ath"] != AccessTokenHash("at-1") || proof["htu"] != f.srv.URL+r.URL.Path {
		f.t.Errorf("proof %v", proof)
	}
	input := r.Header.Get("Signature-Input")
	m := sigInputRe.FindStringSubmatch(input)
	if m == nil {
		f.t.Fatalf("Signature-Input %q", input)
	}
	var components []string
	for _, c := range strings.Fields(m[1]) {
		components = append(components, strings.Trim(c, `"`))
	}
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Digest") != ContentDigest(body) || !slices.Contains(components, "content-digest") || !slices.Contains(components, "idempotency-key") {
			f.t.Errorf("body coverage: %v", components)
		}
	}
	// Rebuild the base from what arrived, as the server does.
	clone := r.Clone(context.Background())
	clone.URL.Scheme, clone.URL.Host = "http", r.Host
	base, err := signatureBase(clone, components, strings.TrimPrefix(input, "sig1="))
	if err != nil {
		f.t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("Signature"), "sig1=:"), ":"))
	if err := VerifyES256(f.sigKey, []byte(base), sig); err != nil {
		f.t.Errorf("signature does not verify: %v\n%s", err, base)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"items":[],"next_cursor":null}`)
}

func TestClientCredentialsAndSignedCallsAgainstAFakeIdentra(t *testing.T) {
	authKey, sigKey := mustKey(t), mustKey(t)
	f := newFakeIdentra(t, &authKey.PublicKey, &sigKey.PublicKey)
	c, err := New(Config{Issuer: f.srv.URL + "/realms/acme", ClientID: "acme-sync", AuthKey: authKey, AuthKID: "auth-kid", SigningKey: sigKey, SigningKID: "sig-kid"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Call(ctx, Request{Method: "GET", Path: "/users", Query: url.Values{"limit": {"10"}}}, nil); err != nil {
		t.Fatalf("list: %v", err)
	}
	body := map[string]any{"attributes": map[string]any{"email": "ana@example.com"}}
	if _, err := c.Call(ctx, Request{Method: "POST", Path: "/users", Body: body, IdempotencyKey: "k-1"}, nil); err != nil {
		t.Fatalf("create: %v", err)
	}
	if f.tokens != 1 {
		t.Fatalf("expected the token to be cached, got %d token requests", f.tokens)
	}
}

// parseUncompressed turns an uncompressed P-256 point (0x04||x||y) into a public key,
// rejecting points that are not on the curve.
func parseUncompressed(b []byte) (*ecdsa.PublicKey, error) {
	if _, err := ecdh.P256().NewPublicKey(b); err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(b[1:33]), Y: new(big.Int).SetBytes(b[33:])}, nil
}
