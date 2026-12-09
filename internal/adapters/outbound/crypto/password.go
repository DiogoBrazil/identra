package crypto

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

var _ outbound.PasswordHasher = (*PasswordHasher)(nil)

const (
	// DefaultArgon2MemoryKiB is 64 MiB (RFC 9106 / OWASP recommended baseline).
	DefaultArgon2MemoryKiB uint32 = 65536
	// DefaultArgon2Time is 3 iterations.
	DefaultArgon2Time uint32 = 3
	// DefaultArgon2Threads is 1 thread.
	DefaultArgon2Threads uint8 = 1
	// DefaultArgon2KeyLen is 32 bytes.
	DefaultArgon2KeyLen uint32 = 32
	// DefaultSaltLen is 16 bytes.
	DefaultSaltLen = 16
	// MaxPasswordBytes bounds input size to mitigate computational DoS while allowing passphrases >= 64 chars.
	MaxPasswordBytes = 128
)

var (
	// ErrPasswordTooLong indicates the password exceeds MaxPasswordBytes.
	ErrPasswordTooLong = errors.New("password exceeds maximum allowed length")
	// ErrPasswordEmpty indicates an empty password.
	ErrPasswordEmpty = errors.New("password must not be empty")
	// ErrInvalidHashFormat indicates a malformed PHC Argon2id hash string.
	ErrInvalidHashFormat = errors.New("invalid password hash format")
)

// Argon2Params defines Argon2id cost parameters.
type Argon2Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	KeyLen    uint32
}

// PasswordHasher performs bounded-concurrency Argon2id password hashing and verification.
type PasswordHasher struct {
	params    Argon2Params
	sem       chan struct{}
	dummyHash string
}

// NewPasswordHasher creates a PasswordHasher with OWASP baseline parameters and concurrency limit.
func NewPasswordHasher(params Argon2Params, maxConcurrent int) *PasswordHasher {
	if params.MemoryKiB == 0 {
		params.MemoryKiB = DefaultArgon2MemoryKiB
	}
	if params.Time == 0 {
		params.Time = DefaultArgon2Time
	}
	if params.Threads == 0 {
		params.Threads = DefaultArgon2Threads
	}
	if params.KeyLen == 0 {
		params.KeyLen = DefaultArgon2KeyLen
	}
	if maxConcurrent <= 0 {
		maxConcurrent = max(runtime.GOMAXPROCS(0)*2, 2)
	}

	h := &PasswordHasher{
		params: params,
		sem:    make(chan struct{}, maxConcurrent),
	}
	// Precompute a valid dummy hash with the configured params for constant-time user-not-found checks.
	salt := make([]byte, DefaultSaltLen)
	_, _ = rand.Read(salt)
	dk := argon2.IDKey([]byte("identra-dummy-password"), salt, params.Time, params.MemoryKiB, params.Threads, params.KeyLen)
	h.dummyHash = formatPHC(params, salt, dk)
	return h
}

// Hash hashes a password using Argon2id and returns a versioned PHC string.
func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) == 0 {
		return "", ErrPasswordEmpty
	}
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}

	salt := make([]byte, DefaultSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	dk := argon2.IDKey([]byte(password), salt, h.params.Time, h.params.MemoryKiB, h.params.Threads, h.params.KeyLen)
	defer zeroBytes(dk)
	return formatPHC(h.params, salt, dk), nil
}

// Verify checks whether password matches encodedHash using constant-time comparison.
func (h *PasswordHasher) Verify(ctx context.Context, password, encodedHash string) (bool, error) {
	if len(password) == 0 || len(password) > MaxPasswordBytes {
		return false, nil
	}

	p, salt, expected, err := parsePHC(encodedHash)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-ctx.Done():
		return false, ctx.Err()
	}

	actual := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	defer zeroBytes(actual)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// VerifyDummy performs an Argon2id computation against a precomputed dummy hash
// to equalize timing when a user identifier does not exist.
func (h *PasswordHasher) VerifyDummy(ctx context.Context, password string) {
	_, _ = h.Verify(ctx, password, h.dummyHash)
}

// NeedsRehash returns true if the encoded hash uses weaker or different parameters than current configuration.
func (h *PasswordHasher) NeedsRehash(encodedHash string) bool {
	p, _, _, err := parsePHC(encodedHash)
	if err != nil {
		return true
	}
	return p.MemoryKiB != h.params.MemoryKiB || p.Time != h.params.Time || p.Threads != h.params.Threads || p.KeyLen != h.params.KeyLen
}

func formatPHC(p Argon2Params, salt, hash []byte) string {
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		p.MemoryKiB,
		p.Time,
		p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
}

func parsePHC(encoded string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, ErrInvalidHashFormat
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Argon2Params{}, nil, nil, ErrInvalidHashFormat
	}

	var p Argon2Params
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return Argon2Params{}, nil, nil, ErrInvalidHashFormat
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return Argon2Params{}, nil, nil, ErrInvalidHashFormat
		}
		switch pair[0] {
		case "m":
			p.MemoryKiB = uint32(v)
		case "t":
			p.Time = uint32(v)
		case "p":
			if v == 0 || v > 255 {
				return Argon2Params{}, nil, nil, ErrInvalidHashFormat
			}
			p.Threads = uint8(v)
		default:
			return Argon2Params{}, nil, nil, ErrInvalidHashFormat
		}
	}
	if p.MemoryKiB == 0 || p.Time == 0 || p.Threads == 0 {
		return Argon2Params{}, nil, nil, ErrInvalidHashFormat
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return Argon2Params{}, nil, nil, ErrInvalidHashFormat
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) == 0 {
		return Argon2Params{}, nil, nil, ErrInvalidHashFormat
	}
	p.KeyLen = uint32(len(hash))
	return p, salt, hash, nil
}
