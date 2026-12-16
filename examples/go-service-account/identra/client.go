package identra

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config is what a confidential application needs to call Identra. Values come from the
// console (client_id, kids) and from the realm discovery document (issuer, token endpoint).
type Config struct {
	Issuer     string // https://sso.example.com/realms/acme
	ClientID   string
	AuthKey    *ecdsa.PrivateKey // private key of the registered client_auth key
	AuthKID    string
	SigningKey *ecdsa.PrivateKey // private key of the registered http_signature key (management API only)
	SigningKID string
	Scope      string // permissions to request, e.g. "identra:users:read"; empty = all granted
	HTTPClient *http.Client
	Now        func() time.Time
	DPoPKey    *ecdsa.PrivateKey // optional; a fresh in-memory key is generated when nil
}

// Discovery holds the endpoints this client uses, read from {issuer}/.well-known/openid-configuration.
type Discovery struct {
	Issuer                string `json:"issuer"`
	TokenEndpoint         string `json:"token_endpoint"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
	RevocationEndpoint    string `json:"revocation_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// Client obtains and caches a DPoP-bound client_credentials token and signs management requests.
type Client struct {
	cfg  Config
	dpop *ecdsa.PrivateKey

	mu        sync.Mutex
	discovery *Discovery
	token     string
	renewAt   time.Time
	nonce     string // last DPoP-Nonce received from the token endpoint
}

// New validates cfg and returns a Client. The three keys must be different.
func New(cfg Config) (*Client, error) {
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.AuthKey == nil || cfg.AuthKID == "" {
		return nil, errors.New("issuer, client_id and the client_auth key and kid are required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout: 15 * time.Second,
			// Never follow redirects with credentials attached.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	dpop := cfg.DPoPKey
	if dpop == nil {
		var err error
		if dpop, err = GenerateKey(); err != nil {
			return nil, err
		}
	}
	seen := map[string]string{Thumbprint(&cfg.AuthKey.PublicKey): "client_auth"}
	for purpose, key := range map[string]*ecdsa.PrivateKey{"http_signature": cfg.SigningKey, "dpop": dpop} {
		if key == nil {
			continue
		}
		if other, dup := seen[Thumbprint(&key.PublicKey)]; dup {
			return nil, fmt.Errorf("the %s key must differ from the %s key", purpose, other)
		}
		seen[Thumbprint(&key.PublicKey)] = purpose
	}
	return &Client{cfg: cfg, dpop: dpop}, nil
}

// Discover reads and caches the realm discovery document and checks its issuer.
func (c *Client) Discover(ctx context.Context) (Discovery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.discoverLocked(ctx)
}

func (c *Client) discoverLocked(ctx context.Context) (Discovery, error) {
	if c.discovery != nil {
		return *c.discovery, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return Discovery{}, err
	}
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return Discovery{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Discovery{}, fmt.Errorf("discovery answered %d", resp.StatusCode)
	}
	var d Discovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return Discovery{}, err
	}
	// The issuer in the document must be exactly the configured one (string comparison).
	if d.Issuer != c.cfg.Issuer {
		return Discovery{}, fmt.Errorf("discovery issuer %q differs from the configured %q", d.Issuer, c.cfg.Issuer)
	}
	c.discovery = &d
	return d, nil
}

// TokenResponse is the JSON answer of the token endpoint.
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	Scope            string `json:"scope"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// #region token
// AccessToken returns a cached service account token, requesting a new one ~30 s before expiry.
func (c *Client) AccessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.cfg.Now().Before(c.renewAt) {
		return c.token, nil
	}
	tr, err := c.clientCredentialsLocked(ctx)
	if err != nil {
		return "", err
	}
	margin := 30 * time.Second
	if life := time.Duration(tr.ExpiresIn) * time.Second; life <= 2*margin {
		margin = life / 2
	}
	c.token, c.renewAt = tr.AccessToken, c.cfg.Now().Add(time.Duration(tr.ExpiresIn)*time.Second-margin)
	return c.token, nil
}

// clientCredentialsLocked calls the token endpoint with grant_type=client_credentials. The token
// endpoint always requires a server nonce in the DPoP proof: the first call without one answers
// 400 use_dpop_nonce with a DPoP-Nonce header, and the request is repeated once with a NEW proof
// and a NEW assertion (both have single-use jti).
func (c *Client) clientCredentialsLocked(ctx context.Context) (TokenResponse, error) {
	d, err := c.discoverLocked(ctx)
	if err != nil {
		return TokenResponse{}, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		now := c.cfg.Now()
		assertion, err := ClientAssertion(c.cfg.AuthKey, c.cfg.AuthKID, c.cfg.ClientID, c.cfg.Issuer, now)
		if err != nil {
			return TokenResponse{}, err
		}
		proof, err := DPoPProof(c.dpop, http.MethodPost, d.TokenEndpoint, c.nonce, "", now)
		if err != nil {
			return TokenResponse{}, err
		}
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_assertion_type": {AssertionType},
			"client_assertion":      {assertion},
		}
		if c.cfg.Scope != "" {
			form.Set("scope", c.cfg.Scope)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return TokenResponse{}, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("DPoP", proof)
		resp, err := c.cfg.HTTPClient.Do(req)
		if err != nil {
			return TokenResponse{}, err
		}
		var tr TokenResponse
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&tr)
		resp.Body.Close()
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			c.nonce = n // keep it for the next token request
		}
		if resp.StatusCode == http.StatusBadRequest && tr.Error == "use_dpop_nonce" && attempt == 0 {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return TokenResponse{}, &OAuthError{Status: resp.StatusCode, Code: tr.Error, Description: tr.ErrorDescription}
		}
		if !strings.EqualFold(tr.TokenType, "DPoP") || tr.AccessToken == "" || tr.ExpiresIn <= 0 {
			return TokenResponse{}, errors.New("unexpected token response")
		}
		return tr, nil
	}
	return TokenResponse{}, errors.New("token endpoint kept asking for a DPoP nonce")
}

// #endregion token

// OAuthError is an error answered by a protocol endpoint ({"error": ..., "error_description": ...}).
type OAuthError struct {
	Status      int
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	return fmt.Sprintf("identra answered %d %s: %s", e.Status, e.Code, e.Description)
}

// Problem is an RFC 9457 problem returned by the management API.
type Problem struct {
	Status int    `json:"status"`
	Type   string `json:"type"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func (p *Problem) Error() string {
	return fmt.Sprintf("management API answered %d %s: %s", p.Status, p.Type, p.Detail)
}

// Request describes one management API call.
type Request struct {
	Method         string
	Path           string // relative to {issuer}/api/v1, e.g. "/users"
	Query          url.Values
	Body           any    // encoded as JSON when not nil
	IdempotencyKey string // required by POST /users and POST /clients; reuse it on retries
	IfMatch        string // e.g. `"3"`, the ETag of the current version
}

// #region call
// Call performs a management API request: Authorization: DPoP, a fresh DPoP proof with ath and an
// RFC 9421 signature, plus Content-Digest for bodies. It decodes a 2xx JSON answer into out.
func (c *Client) Call(ctx context.Context, r Request, out any) (http.Header, error) {
	if c.cfg.SigningKey == nil || c.cfg.SigningKID == "" {
		return nil, errors.New("the management API requires the http_signature key and kid")
	}
	token, err := c.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	var body []byte
	if r.Body != nil {
		if body, err = json.Marshal(r.Body); err != nil {
			return nil, err
		}
	}
	target := c.cfg.Issuer + "/api/v1" + r.Path
	if len(r.Query) > 0 {
		target += "?" + r.Query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body, req.ContentLength = http.NoBody, 0
	} else {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Digest", ContentDigest(body))
	}
	req.Header.Set("Accept", "application/json")
	if r.IdempotencyKey != "" {
		req.Header.Set("Idempotency-Key", r.IdempotencyKey)
	}
	if r.IfMatch != "" {
		req.Header.Set("If-Match", r.IfMatch)
	}
	now := c.cfg.Now()
	htu := req.URL.Scheme + "://" + req.URL.Host + req.URL.EscapedPath() // no query in htu
	proof, err := DPoPProof(c.dpop, r.Method, htu, "", token, now)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proof)
	if err := SignRequest(req, c.cfg.SigningKey, c.cfg.SigningKID, now); err != nil {
		return nil, err
	}

	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		c.dropToken() // a revoked key or a changed client invalidates the cached token
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		p := &Problem{Status: resp.StatusCode}
		_ = json.Unmarshal(data, p)
		if p.Detail == "" {
			p.Detail = strings.TrimSpace(resp.Header.Get("WWW-Authenticate") + " " + string(data))
		}
		return resp.Header, p
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.Header, err
		}
	}
	return resp.Header, nil
}

// #endregion call

func (c *Client) dropToken() {
	c.mu.Lock()
	c.token = ""
	c.mu.Unlock()
}

// #region introspect
// Introspect asks Identra whether a token is active (RFC 7662). Only the client that obtained the
// token, or a confidential client listed in its audiences, receives its details; any other answer
// is {"active": false}. Authentication is private_key_jwt; no DPoP proof is needed here.
func (c *Client) Introspect(ctx context.Context, token string) (map[string]any, error) {
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	assertion, err := ClientAssertion(c.cfg.AuthKey, c.cfg.AuthKID, c.cfg.ClientID, c.cfg.Issuer, c.cfg.Now())
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"token":                 {token},
		"client_assertion_type": {AssertionType},
		"client_assertion":      {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.IntrospectionEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("introspection answered %d: %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		code, _ := out["error"].(string)
		desc, _ := out["error_description"].(string)
		return nil, &OAuthError{Status: resp.StatusCode, Code: code, Description: desc}
	}
	return out, nil
}

// #endregion introspect
