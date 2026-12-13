package secjson

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func FuzzDecodeSingleObjectNoDupes(f *testing.F) {
	for _, seed := range []string{
		`{"jti":"one"}`,
		`{"jti":"one","jti":"two"}`,
		`{"nested":{"kid":"one","kid":"two"}}`,
		`{"jti":"one"} {}`,
		``,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		var fields map[string]json.RawMessage
		_ = DecodeSingleObjectNoDupes(raw, &fields)
	})
}

func FuzzParseStrictP256PublicJWK(f *testing.F) {
	params := elliptic.P256().Params()
	x, y := make([]byte, 32), make([]byte, 32)
	params.Gx.FillBytes(x)
	params.Gy.FillBytes(y)
	validJWK, err := json.Marshal(map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(validJWK)
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`))
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"x","x":"y","y":"z"}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = ParseStrictP256PublicJWK(raw)
	})
}
