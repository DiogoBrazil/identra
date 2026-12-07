package crypto

import (
	"encoding/json"
	"testing"
)

func TestGenerateAndDecryptES256Key(t *testing.T) {
	cipher, err := NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}

	generated, err := GenerateES256Key(cipher, "realm-uuid-1")
	if err != nil {
		t.Fatalf("GenerateES256Key: %v", err)
	}
	if generated.Algorithm != "ES256" || generated.KID == "" {
		t.Fatalf("unexpected generated key metadata: alg=%s kid=%s", generated.Algorithm, generated.KID)
	}

	var raw map[string]any
	if err := json.Unmarshal(generated.PublicJWK, &raw); err != nil {
		t.Fatalf("unmarshal public JWK: %v", err)
	}
	if _, hasPrivate := raw["d"]; hasPrivate {
		t.Fatal("public JWK must NEVER expose private parameter d")
	}
	if raw["kty"] != "EC" || raw["crv"] != "P-256" || raw["alg"] != "ES256" {
		t.Fatalf("unexpected JWK fields: %v", raw)
	}

	decrypted, err := DecryptES256PrivateKey(cipher, "realm-uuid-1", generated.PrivateKeyEnc)
	if err != nil {
		t.Fatalf("DecryptES256PrivateKey: %v", err)
	}
	if !decrypted.Equal(generated.PrivateKey) {
		t.Fatal("decrypted private key does not match generated key")
	}

	if _, err := DecryptES256PrivateKey(cipher, "realm-uuid-2", generated.PrivateKeyEnc); err == nil {
		t.Fatal("expected decryption failure when realm AAD mismatches")
	}
}
