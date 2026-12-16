// Package secjson provides strict JSON decoding (rejecting duplicate object keys and
// trailing tokens) and strict ECDSA P-256 public JWK validation with RFC 7638 thumbprints.
package secjson

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

const maxJWKBytes = 8 << 10

// RejectDuplicateKeys verifies that raw contains exactly one valid JSON value with no
// duplicate keys in any JSON object (at any nesting depth) and no trailing tokens.
func RejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := scanValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

// DecodeSingleObjectNoDupes rejects duplicate JSON keys and trailing data, then decodes into dst.
func DecodeSingleObjectNoDupes(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	if err := RejectDuplicateKeys(trimmed); err != nil {
		return err
	}
	return json.Unmarshal(trimmed, dst)
}

// ExactMemberNames rejects casing aliases before decoding security fields into
// a Go struct. Unrelated JWT extensions remain available to other consumers.
func ExactMemberNames(fields map[string]json.RawMessage, reserved ...string) bool {
	for field := range fields {
		for _, name := range reserved {
			if field != name && strings.EqualFold(field, name) {
				return false
			}
		}
	}
	return true
}

func scanValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("expected string key in JSON object")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("expected closing '}'")
		}
	case '[':
		for dec.More() {
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("expected closing ']'")
		}
	}
	return nil
}

// ParsedP256JWK holds a validated ECDSA P-256 public key and its metadata.
type ParsedP256JWK struct {
	PublicKey     *ecdsa.PublicKey
	Thumbprint    []byte
	ThumbprintJKT string
	KID           string
	Use           string
	Alg           string
	KeyOps        []string
	X             string
	Y             string
}

var allowedPublicJWKFields = map[string]bool{
	"kty":     true,
	"crv":     true,
	"x":       true,
	"y":       true,
	"kid":     true,
	"use":     true,
	"alg":     true,
	"key_ops": true,
}

// ParseStrictP256PublicJWK parses a JSON-encoded EC P-256 public JWK, rejecting duplicate
// keys, private material, remote key references (jku/x5u), unsupported metadata, and off-curve points.
func ParseStrictP256PublicJWK(raw []byte) (ParsedP256JWK, error) {
	if len(raw) == 0 || len(raw) > maxJWKBytes {
		return ParsedP256JWK{}, errors.New("invalid JWK size")
	}
	var fields map[string]json.RawMessage
	if err := DecodeSingleObjectNoDupes(raw, &fields); err != nil {
		return ParsedP256JWK{}, fmt.Errorf("malformed JWK JSON: %w", err)
	}
	for k := range fields {
		if !allowedPublicJWKFields[k] {
			return ParsedP256JWK{}, fmt.Errorf("disallowed JWK field %q", k)
		}
	}
	var doc struct {
		Kty    string   `json:"kty"`
		Crv    string   `json:"crv"`
		X      string   `json:"x"`
		Y      string   `json:"y"`
		KID    string   `json:"kid"`
		Use    string   `json:"use"`
		Alg    string   `json:"alg"`
		KeyOps []string `json:"key_ops"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ParsedP256JWK{}, fmt.Errorf("decode JWK fields: %w", err)
	}
	if doc.Kty != "EC" {
		return ParsedP256JWK{}, fmt.Errorf("unsupported kty %q: must be EC", doc.Kty)
	}
	if doc.Crv != "P-256" {
		return ParsedP256JWK{}, fmt.Errorf("unsupported crv %q: must be P-256", doc.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(doc.X)
	if err != nil || len(xb) != 32 {
		return ParsedP256JWK{}, errors.New("invalid P-256 x coordinate")
	}
	yb, err := base64.RawURLEncoding.DecodeString(doc.Y)
	if err != nil || len(yb) != 32 {
		return ParsedP256JWK{}, errors.New("invalid P-256 y coordinate")
	}

	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xb)
	copy(uncompressed[33:65], yb)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return ParsedP256JWK{}, errors.New("invalid P-256 curve point")
	}

	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}

	if doc.Use != "" && doc.Use != "sig" {
		return ParsedP256JWK{}, fmt.Errorf("incompatible JWK use %q", doc.Use)
	}
	if len(doc.KeyOps) > 0 {
		if len(doc.KeyOps) != 1 || doc.KeyOps[0] != "verify" {
			return ParsedP256JWK{}, errors.New("incompatible JWK key_ops: only [\"verify\"] is allowed")
		}
	}

	joseKey := &jose.JSONWebKey{Key: pub}
	tp, err := joseKey.Thumbprint(crypto.SHA256)
	if err != nil || len(tp) != 32 {
		return ParsedP256JWK{}, fmt.Errorf("compute RFC 7638 thumbprint: %w", err)
	}

	return ParsedP256JWK{
		PublicKey:     pub,
		Thumbprint:    tp,
		ThumbprintJKT: base64.RawURLEncoding.EncodeToString(tp),
		KID:           doc.KID,
		Use:           doc.Use,
		Alg:           doc.Alg,
		KeyOps:        doc.KeyOps,
		X:             base64.RawURLEncoding.EncodeToString(xb),
		Y:             base64.RawURLEncoding.EncodeToString(yb),
	}, nil
}
