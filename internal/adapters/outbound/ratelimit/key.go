package ratelimit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"sync"
	"uuid"

	"golang.org/x/crypto/hkdf"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/shared/ipkey"
)

const keyHashHKDFInfo = "identra:ratelimit:key-hash:v1"

type hmacState struct {
	mac hash.Hash
	buf []byte
	sum [32]byte
}

// KeyHasher derives keyed HMAC-SHA256 digests for rate-limit bucket keys so that
// personal identifiers (e-mail, CPF, phone) and IPs are never stored in plaintext
// nor reversible offline from PostgreSQL dumps or WAL archives.
type KeyHasher struct {
	key  []byte
	pool sync.Pool
}

// NewKeyHasher derives a dedicated 32-byte HMAC key from masterKey via HKDF-SHA256.
// When masterKey is empty (e.g. isolated unit tests), an ephemeral 32-byte random key is generated.
func NewKeyHasher(masterKey []byte) *KeyHasher {
	derived := make([]byte, 32)
	ok := false
	if len(masterKey) >= 16 {
		r := hkdf.New(sha256.New, masterKey, nil, []byte(keyHashHKDFInfo))
		if _, err := io.ReadFull(r, derived); err == nil {
			ok = true
		}
	}
	if !ok {
		_, _ = rand.Read(derived)
	}
	kh := &KeyHasher{key: derived}
	kh.pool.New = func() any {
		return &hmacState{
			mac: hmac.New(sha256.New, kh.key),
			buf: make([]byte, 0, 256),
		}
	}
	return kh
}

// Hash computes the 32-byte HMAC-SHA256 digest for (policy, realmID, dimension, rawKey).
// When dimension is DimIPPrefix, rawKey is automatically normalized to IPv4 /32 or IPv6 /64.
func (h *KeyHasher) Hash(policy outbound.RateLimitPolicy, realmID uuid.UUID, dimension, rawKey string) [32]byte {
	val := rawKey
	if dimension == outbound.DimIPPrefix {
		val = ipkey.Prefix(rawKey)
	}
	state := h.pool.Get().(*hmacState)
	state.mac.Reset()
	b := state.buf[:0]
	b = append(b, policy...)
	b = append(b, 0)
	b, _ = realmID.AppendText(b)
	b = append(b, 0)
	b = append(b, dimension...)
	b = append(b, 0)
	b = append(b, val...)
	_, _ = state.mac.Write(b)
	state.mac.Sum(state.sum[:0])
	out := state.sum
	if cap(b) <= 4096 {
		state.buf = b[:0]
	} else {
		state.buf = make([]byte, 0, 256)
	}
	h.pool.Put(state)
	return out
}

// HashHex returns the hex-encoded HMAC-SHA256 digest.
func (h *KeyHasher) HashHex(policy outbound.RateLimitPolicy, realmID uuid.UUID, dimension, rawKey string) string {
	sum := h.Hash(policy, realmID, dimension, rawKey)
	return hex.EncodeToString(sum[:])
}
