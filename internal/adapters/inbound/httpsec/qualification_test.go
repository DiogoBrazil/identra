package httpsec_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dunglas/httpsfv"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/yaronf/httpsign"
)

// TestPhase0RFC7638ThumbprintVectors verifies RFC 7638 JWK SHA-256 thumbprint consistency
// between go-jose/v4 and direct canonical JSON serialization.
func TestPhase0RFC7638ThumbprintVectors(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := &jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "k1", Use: "sig", Algorithm: "ES256"}
	got, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(xb),
		base64.RawURLEncoding.EncodeToString(yb))
	want := sha256.Sum256([]byte(canon))
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("RFC 7638 thumbprint mismatch: got %x want %x", got, want[:])
	}
}

// TestPhase0RFC9421AndRFC9530Qualification validates yaronf/httpsign v0.7.0 against
// the full Identra Management profile, RFC 9530 Content-Digest, tampering checks, and an
// independent RFC 9421 signature base + IEEE P1363 ECDSA P-256 verifier.
func TestPhase0RFC9421AndRFC9530Qualification(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		method    string
		target    string
		body      []byte
		wantQuery string
	}{
		{
			name:      "get_empty_query",
			method:    http.MethodGet,
			target:    "https://auth.example.com/realms/acme/api/v1/users",
			wantQuery: "?",
		},
		{
			name:      "get_repeated_query",
			method:    http.MethodGet,
			target:    "https://auth.example.com/realms/acme/api/v1/users?limit=10&tag=a&tag=b",
			wantQuery: "?limit=10&tag=a&tag=b",
		},
		{
			name:      "post_with_body",
			method:    http.MethodPost,
			target:    "https://auth.example.com/realms/acme/api/v1/users",
			body:      []byte(`{"attributes":{"email":"a@b.test"}}`),
			wantQuery: "?",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != nil {
				bodyReader = bytes.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.target, bodyReader)
			req.Host = "auth.example.com"
			req.Header.Set("Authorization", "DPoP tok123")
			req.Header.Set("DPoP", "proof123")

			fields := httpsign.Headers("@method", "@scheme", "@authority", "@path", "@query", "authorization", "dpop")
			if tc.body != nil {
				req.Header.Set("Content-Type", "application/json")
				digestHdr, err := httpsign.GenerateContentDigestHeader(&req.Body, []string{httpsign.DigestSha256}, httpsign.NewDigestOptions().SetMaxBodySize(1<<20))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Digest", digestHdr)
				fields = httpsign.Headers("@method", "@scheme", "@authority", "@path", "@query", "authorization", "dpop", "content-type", "content-digest")
			}

			cfg := httpsign.NewSignConfig().
				SetKeyID("http-k1").
				SetTag("identra-management").
				SetNonce("nonce-1").
				SetExpiresAfter(60)
			signer, err := httpsign.NewP256Signer(*priv, cfg, fields)
			if err != nil {
				t.Fatal(err)
			}
			sigInput, sig, err := httpsign.SignRequest("sig1", *signer, req)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Signature-Input", sigInput)
			req.Header.Set("Signature", sig)

			// Independent RFC 9421 signature base + raw IEEE P1363 signature verification.
			siDict, err := httpsfv.UnmarshalDictionary(req.Header.Values("Signature-Input"))
			if err != nil {
				t.Fatal(err)
			}
			sigDict, err := httpsfv.UnmarshalDictionary(req.Header.Values("Signature"))
			if err != nil {
				t.Fatal(err)
			}
			siMember, _ := siDict.Get("sig1")
			il := siMember.(httpsfv.InnerList)
			sigParamsSerialized, err := httpsfv.Marshal(il)
			if err != nil {
				t.Fatal(err)
			}

			var sb strings.Builder
			sb.WriteString(fmt.Sprintf("\"@method\": %s\n", tc.method))
			sb.WriteString("\"@scheme\": https\n")
			sb.WriteString("\"@authority\": auth.example.com\n")
			sb.WriteString("\"@path\": /realms/acme/api/v1/users\n")
			sb.WriteString(fmt.Sprintf("\"@query\": %s\n", tc.wantQuery))
			sb.WriteString("\"authorization\": DPoP tok123\n")
			sb.WriteString("\"dpop\": proof123\n")
			if tc.body != nil {
				sum := sha256.Sum256(tc.body)
				wantDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
				if req.Header.Get("Content-Digest") != wantDigest {
					t.Fatalf("digest mismatch: got %q want %q", req.Header.Get("Content-Digest"), wantDigest)
				}
				sb.WriteString("\"content-type\": application/json\n")
				sb.WriteString("\"content-digest\": " + wantDigest + "\n")
			}
			sb.WriteString("\"@signature-params\": " + sigParamsSerialized)

			sigMember, _ := sigDict.Get("sig1")
			rawSig := sigMember.(httpsfv.Item).Value.([]byte)
			if len(rawSig) != 64 {
				t.Fatalf("expected 64-byte IEEE P1363 signature, got %d", len(rawSig))
			}
			digest := sha256.Sum256([]byte(sb.String()))
			r := new(big.Int).SetBytes(rawSig[:32])
			s := new(big.Int).SetBytes(rawSig[32:])
			if !ecdsa.Verify(&priv.PublicKey, digest[:], r, s) {
				t.Fatalf("independent RFC 9421 verification failed")
			}

			// Verify via yaronf/httpsign with nonce callback and policy bounds.
			var seenNonce string
			vCfg := httpsign.NewVerifyConfig().
				SetKeyID("http-k1").
				SetAllowedAlgs([]string{"ecdsa-p256-sha256"}).
				SetAllowedTags([]string{"identra-management"}).
				SetNotNewerThan(5 * time.Second).
				SetNotOlderThan(60 * time.Second).
				SetRejectExpired(true).
				SetNonceValidator(func(n string) error {
					seenNonce = n
					return nil
				})
			verifier, err := httpsign.NewP256Verifier(priv.PublicKey, vCfg, fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := httpsign.VerifyRequest("sig1", *verifier, req); err != nil {
				t.Fatalf("httpsign VerifyRequest failed: %v", err)
			}
			if seenNonce != "nonce-1" {
				t.Fatalf("expected nonce-1, got %q", seenNonce)
			}

			// Tampered query must fail.
			reqTampered := req.Clone(req.Context())
			reqTampered.URL.RawQuery = "tampered=1"
			if err := httpsign.VerifyRequest("sig1", *verifier, reqTampered); err == nil {
				t.Fatal("expected VerifyRequest failure on tampered query")
			}
		})
	}
}
