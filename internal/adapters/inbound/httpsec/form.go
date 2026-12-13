// Package httpsec implements protocol-level HTTP security verifiers for
// private_key_jwt (RFC 7523 / RFC 10070), DPoP (RFC 9449), public target capture,
// and HTTP Message Signatures (RFC 9421 / RFC 9530).
package httpsec

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

const maxFormBodyBytes = 1 << 20 // 1 MiB

var (
	// ErrInvalidFormRequest indicates a malformed or ambiguous OAuth form request.
	ErrInvalidFormRequest = errors.New("invalid form request")
)

// ParseStrictOAuthForm parses an application/x-www-form-urlencoded POST body without query
// parameters and rejects duplicate keys for any named single-value parameter.
func ParseStrictOAuthForm(r *http.Request, singleValueParams ...string) (url.Values, error) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, fmt.Errorf("%w: query parameters are not permitted on this endpoint", ErrInvalidFormRequest)
	}
	ct := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil, fmt.Errorf("%w: Content-Type must be application/x-www-form-urlencoded", ErrInvalidFormRequest)
	}
	if r.Body == nil {
		return url.Values{}, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxFormBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to read request body", ErrInvalidFormRequest)
	}
	if int64(len(raw)) > maxFormBodyBytes {
		return nil, fmt.Errorf("%w: request body too large", ErrInvalidFormRequest)
	}
	vals, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed form encoding", ErrInvalidFormRequest)
	}
	for _, k := range singleValueParams {
		if len(vals[k]) > 1 {
			return nil, fmt.Errorf("%w: duplicate parameter %q", ErrInvalidFormRequest, k)
		}
	}
	// Guard against duplicate Authorization headers as well.
	if len(r.Header.Values("Authorization")) > 1 {
		return nil, fmt.Errorf("%w: multiple Authorization headers are not permitted", ErrInvalidFormRequest)
	}
	return vals, nil
}

// FormValue returns the single trimmed-presence value for key, or empty if absent.
func FormValue(vals url.Values, key string) string {
	return vals.Get(key)
}

// HasFormParam reports whether key appears in vals (even if empty).
func HasFormParam(vals url.Values, key string) bool {
	_, ok := vals[key]
	return ok
}

// HasBasicAuthHeader reports whether the request carries an Authorization Basic header.
func HasBasicAuthHeader(r *http.Request) bool {
	for _, v := range r.Header.Values("Authorization") {
		scheme, _, ok := strings.Cut(v, " ")
		if ok && strings.EqualFold(strings.TrimSpace(scheme), "Basic") {
			return true
		}
	}
	return false
}
