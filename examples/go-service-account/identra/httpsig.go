package identra

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// SignatureTag is the tag Identra requires on management API signatures.
const SignatureTag = "identra-management"

// #region httpsig
// SignRequest adds one RFC 9421 signature, labelled sig1, to a management API request that
// already carries Authorization and DPoP. The covered components are those Identra requires:
//
//	"@method" "@scheme" "@authority" "@path" "@query" "authorization" "dpop"
//	+ "idempotency-key"                  on POST /users and POST /clients
//	+ "if-match"                         whenever If-Match is sent
//	+ "content-type" "content-digest"    when the request has a body
func SignRequest(req *http.Request, key *ecdsa.PrivateKey, keyID string, now time.Time) error {
	components := []string{"@method", "@scheme", "@authority", "@path", "@query", "authorization", "dpop"}
	for _, h := range []string{"Idempotency-Key", "If-Match"} {
		if req.Header.Get(h) != "" {
			components = append(components, strings.ToLower(h))
		}
	}
	if req.Header.Get("Content-Digest") != "" {
		components = append(components, "content-type", "content-digest")
	}

	quoted := make([]string, len(components))
	for i, c := range components {
		quoted[i] = `"` + c + `"`
	}
	params := fmt.Sprintf(`(%s);created=%d;expires=%d;nonce="%s";keyid="%s";alg="ecdsa-p256-sha256";tag="%s"`,
		strings.Join(quoted, " "), now.Unix(), now.Add(60*time.Second).Unix(), RandomID(), keyID, SignatureTag)

	base, err := signatureBase(req, components, params)
	if err != nil {
		return err
	}
	sig, err := signRaw(key, []byte(base))
	if err != nil {
		return err
	}
	req.Header.Set("Signature-Input", "sig1="+params)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}

// signatureBase builds the RFC 9421 §2.5 signature base: one line per covered component and the
// @signature-params line last, joined by "\n" without a trailing newline.
func signatureBase(req *http.Request, components []string, params string) (string, error) {
	var b strings.Builder
	for _, c := range components {
		var value string
		switch c {
		case "@method":
			value = req.Method
		case "@scheme":
			value = strings.ToLower(req.URL.Scheme)
		case "@authority":
			value = strings.ToLower(req.URL.Host) // keep a non-default port, as in the request
		case "@path":
			value = req.URL.EscapedPath()
		case "@query":
			value = "?" + req.URL.RawQuery // "?" alone when there is no query
		default:
			values := req.Header.Values(c)
			if len(values) != 1 {
				return "", fmt.Errorf("header %s must be present exactly once", c)
			}
			value = strings.TrimSpace(values[0])
		}
		fmt.Fprintf(&b, "%q: %s\n", c, value)
	}
	fmt.Fprintf(&b, "%q: %s", "@signature-params", params)
	return b.String(), nil
}

// ContentDigest returns the RFC 9530 Content-Digest of body: sha-256=:<base64>:.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// #endregion httpsig
