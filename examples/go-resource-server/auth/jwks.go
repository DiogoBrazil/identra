// Package auth validates the access tokens Identra issues (ES256 at+jwt, DPoP-bound) in a
// resource server, using only the Go standard library.
package auth

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// #region discovery
// Discover reads {issuer}/.well-known/openid-configuration and returns its jwks_uri, after checking
// that the document's issuer is exactly the configured one.
func Discover(ctx context.Context, client *http.Client, issuer string) (jwksURI string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovery answered %d", resp.StatusCode)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return "", err
	}
	if doc.Issuer != issuer {
		return "", fmt.Errorf("discovery issuer %q differs from %q", doc.Issuer, issuer)
	}
	return doc.JWKSURI, nil
}

// #endregion discovery

// #region jwks
// JWKS caches the realm's public signing keys. Keys are looked up by kid; an unknown kid triggers
// one refresh (at most every MinRefresh), which picks up a key rotation without a restart.
type JWKS struct {
	URI        string
	Client     *http.Client
	MinRefresh time.Duration // default 30s

	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time
}

// Key returns the public key with the given kid.
func (j *JWKS) Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if k, ok := j.keys[kid]; ok {
		return k, nil
	}
	minRefresh := j.MinRefresh
	if minRefresh == 0 {
		minRefresh = 30 * time.Second
	}
	if time.Since(j.fetched) < minRefresh {
		return nil, fmt.Errorf("unknown signing key %q", kid)
	}
	if err := j.refreshLocked(ctx); err != nil {
		return nil, err
	}
	if k, ok := j.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown signing key %q", kid)
}

func (j *JWKS) refreshLocked(ctx context.Context) error {
	j.fetched = time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.URI, nil)
	if err != nil {
		return err
	}
	resp, err := j.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks answered %d", resp.StatusCode)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return err
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, raw := range set.Keys {
		var k struct {
			Kty, Crv, X, Y, Kid, Use, Alg string
		}
		if json.Unmarshal(raw, &k) != nil || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := parseP256(k.Kty, k.Crv, k.X, k.Y)
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	j.keys = keys
	return nil
}

// #endregion jwks

var b64 = base64.RawURLEncoding

// parseP256 converts JWK coordinates into a public key, checking the point is on the curve.
func parseP256(kty, crv, x, y string) (*ecdsa.PublicKey, error) {
	if kty != "EC" || crv != "P-256" {
		return nil, errors.New("only EC P-256 keys are accepted")
	}
	xb, err1 := b64.DecodeString(x)
	yb, err2 := b64.DecodeString(y)
	if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
		return nil, errors.New("invalid P-256 coordinates")
	}
	if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, xb...), yb...)); err != nil {
		return nil, errors.New("point is not on P-256")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}, nil
}
