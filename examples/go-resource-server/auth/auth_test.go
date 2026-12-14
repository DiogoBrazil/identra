package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testIssuer = "https://sso.example.com/realms/acme"

// fixture plays Identra (signing key and JWKS) and a browser (DPoP key).
type fixture struct {
	t      *testing.T
	signer *ecdsa.PrivateKey
	dpop   *ecdsa.PrivateKey
	jwks   *httptest.Server
	cfg    *Config
	now    time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, signer: mustKey(t), dpop: mustKey(t), now: time.Now()}
	f.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jwk := jwkOf(&f.signer.PublicKey)
		jwk["kid"], jwk["use"], jwk["alg"] = "sig-1", "sig", "ES256"
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}))
	t.Cleanup(f.jwks.Close)
	f.cfg = &Config{
		Issuer:         testIssuer,
		Audience:       "acme-api",
		AllowedClients: []string{"acme-web"},
		PublicOrigin:   "https://api.example.com",
		Keys:           &JWKS{URI: f.jwks.URL, Client: f.jwks.Client()},
		Replay:         &MemoryReplayStore{},
		Now:            func() time.Time { return f.now },
	}
	return f
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwkOf(pub *ecdsa.PublicKey) map[string]any {
	var x, y [32]byte
	pub.X.FillBytes(x[:])
	pub.Y.FillBytes(y[:])
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(x[:]), "y": b64.EncodeToString(y[:])}
}

func sign(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig)
}

func (f *fixture) accessToken(mod func(h, c map[string]any)) string {
	jwk := jwkOf(&f.dpop.PublicKey)
	jkt := publicJWK{Kty: "EC", Crv: "P-256", X: jwk["x"].(string), Y: jwk["y"].(string)}.thumbprint()
	h := map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "sig-1"}
	c := map[string]any{
		"iss": testIssuer, "sub": "user-1", "aud": []string{"acme-web", "acme-api"}, "client_id": "acme-web",
		"scope": "openid orders:read", "iat": f.now.Unix(), "nbf": f.now.Unix(), "exp": f.now.Add(5 * time.Minute).Unix(),
		"jti": "at-1", "cnf": map[string]any{"jkt": jkt},
	}
	if mod != nil {
		mod(h, c)
	}
	return sign(f.t, f.signer, h, c)
}

func (f *fixture) proof(key *ecdsa.PrivateKey, method, htu, token string, mod func(h, c map[string]any)) string {
	sum := sha256.Sum256([]byte(token))
	h := map[string]any{"alg": "ES256", "typ": "dpop+jwt", "jwk": jwkOf(&key.PublicKey)}
	c := map[string]any{"jti": fmt.Sprintf("p-%d", time.Now().UnixNano()), "htm": method, "htu": htu, "iat": f.now.Unix(), "ath": b64.EncodeToString(sum[:])}
	if mod != nil {
		mod(h, c)
	}
	return sign(f.t, key, h, c)
}

func request(authz, proof string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://10.0.0.7:8080/api/me?page=2", nil) // internal address: htu uses PublicOrigin
	if authz != "" {
		r.Header.Set("Authorization", authz)
	}
	if proof != "" {
		r.Header.Set("DPoP", proof)
	}
	return r
}

const htu = "https://api.example.com/api/me"

func TestValidateAcceptsADPoPBoundToken(t *testing.T) {
	f := newFixture(t)
	at := f.accessToken(nil)
	p, err := f.cfg.Validate(request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil)))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if p.Subject != "user-1" || p.ClientID != "acme-web" || !p.HasScope("orders:read") {
		t.Fatalf("unexpected principal %+v", p)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name string
		req  func(f *fixture) *http.Request
		code string
		msg  string
	}{
		{"bearer scheme", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("Bearer "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "use Authorization: DPoP"},
		{"no proof", func(f *fixture) *http.Request { return request("DPoP "+f.accessToken(nil), "") }, "invalid_dpop_proof", "single DPoP header"},
		{"wrong audience", func(f *fixture) *http.Request {
			at := f.accessToken(func(_, c map[string]any) { c["aud"] = []string{"acme-web"} })
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "aud"},
		{"wrong issuer", func(f *fixture) *http.Request {
			at := f.accessToken(func(_, c map[string]any) { c["iss"] = "https://sso.example.com/realms/other" })
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "issuer"},
		{"expired", func(f *fixture) *http.Request {
			at := f.accessToken(func(_, c map[string]any) { c["exp"] = f.now.Add(-time.Minute).Unix() })
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "expired"},
		{"client not allowed", func(f *fixture) *http.Request {
			at := f.accessToken(func(_, c map[string]any) { c["client_id"] = "other-app" })
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "client not allowed"},
		{"ID token instead of access token", func(f *fixture) *http.Request {
			at := f.accessToken(func(h, _ map[string]any) { h["typ"] = "JWT" })
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "at+jwt"},
		{"not DPoP-bound", func(f *fixture) *http.Request {
			at := f.accessToken(func(_, c map[string]any) { delete(c, "cnf") })
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil))
		}, "invalid_token", "cnf.jkt"},
		{"signed by an unknown key", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			forged := sign(t, mustKey(t), map[string]any{"alg": "ES256", "typ": "at+jwt", "kid": "sig-1"}, decodeClaims(at))
			return request("DPoP "+forged, f.proof(f.dpop, "GET", htu, forged, nil))
		}, "invalid_token", "invalid signature"},
		{"proof from another key", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("DPoP "+at, f.proof(mustKey(t), "GET", htu, at, nil))
		}, "invalid_dpop_proof", "cnf.jkt"},
		{"wrong method", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("DPoP "+at, f.proof(f.dpop, "POST", htu, at, nil))
		}, "invalid_dpop_proof", "htm"},
		{"wrong htu", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("DPoP "+at, f.proof(f.dpop, "GET", "http://10.0.0.7:8080/api/me", at, nil))
		}, "invalid_dpop_proof", "htu"},
		{"wrong ath", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, "another-token", nil))
		}, "invalid_dpop_proof", "ath"},
		{"old proof", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, func(_, c map[string]any) { c["iat"] = f.now.Add(-2 * time.Minute).Unix() }))
		}, "invalid_dpop_proof", "too old"},
		{"proof with kid instead of jwk", func(f *fixture) *http.Request {
			at := f.accessToken(nil)
			return request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, func(h, _ map[string]any) { h["kid"] = "x" }))
		}, "invalid_dpop_proof", "embedded jwk"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			_, err := f.cfg.Validate(tc.req(f))
			ae, ok := err.(*AuthError)
			if !ok || ae.Code != tc.code || !strings.Contains(ae.Description, tc.msg) {
				t.Fatalf("got %v, want %s containing %q", err, tc.code, tc.msg)
			}
		})
	}
}

func TestValidateRejectsAReplayedProof(t *testing.T) {
	f := newFixture(t)
	at := f.accessToken(nil)
	proof := f.proof(f.dpop, "GET", htu, at, nil)
	if _, err := f.cfg.Validate(request("DPoP "+at, proof)); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := f.cfg.Validate(request("DPoP "+at, proof)); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("replay: got %v", err)
	}
}

func TestMiddlewareAnswersWithADPoPChallenge(t *testing.T) {
	f := newFixture(t)
	h := f.cfg.Middleware(RequireScope("orders:write", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, request("Bearer x", ""))
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), `DPoP error="invalid_token"`) {
		t.Fatalf("401: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	at := f.accessToken(nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, request("DPoP "+at, f.proof(f.dpop, "GET", htu, at, nil)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) {
		t.Fatalf("403: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func decodeClaims(jwt string) map[string]any {
	b, _ := b64.DecodeString(strings.Split(jwt, ".")[1])
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}
