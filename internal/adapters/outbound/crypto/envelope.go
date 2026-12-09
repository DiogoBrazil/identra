// Package crypto implements cryptographic outbound ports (AES-256-GCM envelope encryption,
// Argon2id password hashing, ES256 signing key generation, TOTP, and HKDF index derivation).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

const envelopeFormatVersion byte = 0x01

var _ outbound.EnvelopeCipher = (*EnvelopeCipher)(nil)

// EnvelopeCipher performs authenticated encryption (AES-256-GCM) using keys derived
// per purpose from an external Master Key via HKDF-SHA256.
type EnvelopeCipher struct {
	masterKey []byte
}

// NewEnvelopeCipher validates the Master Key (>= 32 bytes) and returns an EnvelopeCipher.
func NewEnvelopeCipher(masterKey []byte) (*EnvelopeCipher, error) {
	if len(masterKey) < 32 {
		return nil, fmt.Errorf("master key must be at least 32 bytes (got %d)", len(masterKey))
	}
	copied := make([]byte, len(masterKey))
	copy(copied, masterKey)
	return &EnvelopeCipher{masterKey: copied}, nil
}

// Encrypt derives a purpose-specific 256-bit key via HKDF-SHA256 and encrypts plaintext with AES-256-GCM.
// Output layout: [1-byte version | 12-byte nonce | ciphertext+tag].
func (c *EnvelopeCipher) Encrypt(purpose string, aad, plaintext []byte) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("purpose is required")
	}
	aead, err := c.aeadForPurpose(purpose)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	out := make([]byte, 1+len(nonce), 1+len(nonce)+len(plaintext)+aead.Overhead())
	out[0] = envelopeFormatVersion
	copy(out[1:], nonce)
	out = aead.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Decrypt verifies format version, AAD, and authentication tag before returning plaintext.
func (c *EnvelopeCipher) Decrypt(purpose string, aad, ciphertext []byte) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("purpose is required")
	}
	if len(ciphertext) < 1 {
		return nil, errors.New("empty ciphertext")
	}
	if ciphertext[0] != envelopeFormatVersion {
		return nil, fmt.Errorf("unsupported envelope version %d", ciphertext[0])
	}

	aead, err := c.aeadForPurpose(purpose)
	if err != nil {
		return nil, err
	}

	nonceSize := aead.NonceSize()
	if len(ciphertext) < 1+nonceSize+aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}

	nonce := ciphertext[1 : 1+nonceSize]
	sealed := ciphertext[1+nonceSize:]
	plaintext, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt envelope: %w", err)
	}
	return plaintext, nil
}

// Reencrypt decrypts ciphertext using the current cipher and re-encrypts it under next.
func (c *EnvelopeCipher) Reencrypt(purpose string, aad, ciphertext []byte, next outbound.EnvelopeCipher) ([]byte, error) {
	if next == nil {
		return nil, errors.New("newCipher is required")
	}
	plaintext, err := c.Decrypt(purpose, aad, ciphertext)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plaintext)
	return next.Encrypt(purpose, aad, plaintext)
}

func (c *EnvelopeCipher) aeadForPurpose(purpose string) (cipher.AEAD, error) {
	reader := hkdf.New(sha256.New, c.masterKey, nil, []byte("identra:envelope:v1:"+purpose))
	key := make([]byte, 32)
	defer zeroBytes(key)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	return aead, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
