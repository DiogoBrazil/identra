package crypto

import (
	"bytes"
	"testing"
)

func TestEnvelopeCipherRoundTripAndFailures(t *testing.T) {
	masterKey1 := []byte("0123456789abcdef0123456789abcdef")
	masterKey2 := []byte("fedcba9876543210fedcba9876543210")

	c1, err := NewEnvelopeCipher(masterKey1)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	c2, err := NewEnvelopeCipher(masterKey2)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}

	aad := []byte("realm:12345")
	plaintext := []byte("super-sensitive-private-key")

	ct, err := c1.Encrypt("signing_key", aad, plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	got, err := c1.Decrypt("signing_key", aad, ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted mismatch: got %q, want %q", got, plaintext)
	}

	if _, err := c2.Decrypt("signing_key", aad, ct); err == nil {
		t.Fatal("expected decryption failure with wrong master key")
	}
	if _, err := c1.Decrypt("totp_secret", aad, ct); err == nil {
		t.Fatal("expected decryption failure with wrong purpose")
	}
	if _, err := c1.Decrypt("signing_key", []byte("realm:other"), ct); err == nil {
		t.Fatal("expected decryption failure with wrong AAD")
	}

	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := c1.Decrypt("signing_key", aad, tampered); err == nil {
		t.Fatal("expected decryption failure on tampered ciphertext")
	}

	rotated, err := c1.Reencrypt(c2, "signing_key", aad, ct)
	if err != nil {
		t.Fatalf("Reencrypt: %v", err)
	}
	gotRotated, err := c2.Decrypt("signing_key", aad, rotated)
	if err != nil {
		t.Fatalf("Decrypt rotated: %v", err)
	}
	if !bytes.Equal(gotRotated, plaintext) {
		t.Fatalf("rotated decrypted mismatch: got %q, want %q", gotRotated, plaintext)
	}
}
