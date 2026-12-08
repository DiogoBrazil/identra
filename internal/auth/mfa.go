package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/realm"
)

const (
	userTOTPPurpose   = "user_totp_secret"
	recoveryCodeCount = 10
)

var (
	ErrMFANotConfigured = errors.New("TOTP MFA is not configured")
	ErrInvalidMFACode   = errors.New("invalid MFA verification code")
	ErrMFACodeReused    = errors.New("TOTP code already used in this time window")
	ErrInvalidRecovery  = errors.New("invalid or already used recovery code")
)

type totpMetadata struct {
	Enabled      bool  `json:"enabled"`
	LastTimestep int64 `json:"last_timestep"`
}

// TOTPEnrollment contains the newly generated TOTP secret and otpauth:// URI for activation.
type TOTPEnrollment struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioning_uri"`
}

// TOTPStatus summarizes a user's TOTP configuration and recovery code reserve.
type TOTPStatus struct {
	Enabled                bool
	Pending                bool
	RemainingRecoveryCodes int
}

// MFARepository defines realm-isolated persistence for TOTP credentials and recovery codes.
type MFARepository interface {
	SavePendingTOTP(ctx context.Context, realmID, userID uuid.UUID, secretEncB64 string, auditEvent audit.Event) error
	GetTOTPForUpdate(ctx context.Context, realmID, userID uuid.UUID, fn func(secretEncB64 string, meta totpMetadata) (newMeta *totpMetadata, err error)) error
	ActivateTOTPAndSaveRecoveryCodes(ctx context.Context, realmID, userID uuid.UUID, meta totpMetadata, codeHashes []string, auditEvent audit.Event) error
	ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, codeHash string, auditEvent audit.Event) error
	GetTOTPStatus(ctx context.Context, realmID, userID uuid.UUID) (TOTPStatus, error)
	GetPendingTOTPSecret(ctx context.Context, realmID, userID uuid.UUID) (string, error)
	DisableTOTP(ctx context.Context, realmID, userID uuid.UUID, auditEvent audit.Event) error
}

// PostgresMFARepository implements MFARepository over PostgreSQL 19 within WithinRealmTx.
type PostgresMFARepository struct {
	pool     *pgxpool.Pool
	auditSvc *audit.Service
}

// NewPostgresMFARepository creates a PostgreSQL-backed MFA repository.
func NewPostgresMFARepository(pool *pgxpool.Pool, auditSvc *audit.Service) *PostgresMFARepository {
	return &PostgresMFARepository{pool: pool, auditSvc: auditSvc}
}

func (r *PostgresMFARepository) SavePendingTOTP(ctx context.Context, realmID, userID uuid.UUID, secretEncB64 string, auditEvent audit.Event) error {
	metaBytes, _ := json.Marshal(totpMetadata{Enabled: false, LastTimestep: 0})
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO user_credentials (realm_id, user_id, type, secret_data, metadata)
			VALUES ($1, $2, 'totp', $3, $4)
			ON CONFLICT (realm_id, user_id, type)
			DO UPDATE SET secret_data = EXCLUDED.secret_data, metadata = EXCLUDED.metadata, updated_at = NOW()
		`, realmID, userID, secretEncB64, metaBytes)
		if err != nil {
			return err
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

func (r *PostgresMFARepository) GetTOTPForUpdate(ctx context.Context, realmID, userID uuid.UUID, fn func(secretEncB64 string, meta totpMetadata) (*totpMetadata, error)) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var secretB64 string
		var rawMeta []byte
		err := tx.QueryRow(ctx, `
			SELECT secret_data, metadata
			FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
			FOR UPDATE
		`, realmID, userID).Scan(&secretB64, &rawMeta)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrMFANotConfigured
			}
			return err
		}
		var meta totpMetadata
		_ = json.Unmarshal(rawMeta, &meta)
		nextMeta, err := fn(secretB64, meta)
		if err != nil {
			return err
		}
		if nextMeta != nil {
			b, err := json.Marshal(*nextMeta)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				UPDATE user_credentials SET metadata = $1, updated_at = NOW()
				WHERE realm_id = $2 AND user_id = $3 AND type = 'totp'
			`, b, realmID, userID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *PostgresMFARepository) ActivateTOTPAndSaveRecoveryCodes(ctx context.Context, realmID, userID uuid.UUID, meta totpMetadata, codeHashes []string, auditEvent audit.Event) error {
	metaBytes, _ := json.Marshal(meta)
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE user_credentials SET metadata = $1, updated_at = NOW()
			WHERE realm_id = $2 AND user_id = $3 AND type = 'totp'
		`, metaBytes, realmID, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE realm_id = $1 AND user_id = $2`, realmID, userID); err != nil {
			return err
		}
		for _, h := range codeHashes {
			if _, err := tx.Exec(ctx, `
				INSERT INTO mfa_recovery_codes (realm_id, user_id, code_hash)
				VALUES ($1, $2, $3)
			`, realmID, userID, h); err != nil {
				return err
			}
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

func (r *PostgresMFARepository) ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, codeHash string, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			UPDATE mfa_recovery_codes
			SET used_at = NOW()
			WHERE id = (
				SELECT id FROM mfa_recovery_codes
				WHERE realm_id = $1 AND user_id = $2 AND code_hash = $3 AND used_at IS NULL
				LIMIT 1
				FOR UPDATE
			)
			RETURNING id
		`, realmID, userID, codeHash).Scan(&id)
		if err != nil {
			return ErrInvalidRecovery
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = id.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

func (r *PostgresMFARepository) GetTOTPStatus(ctx context.Context, realmID, userID uuid.UUID) (TOTPStatus, error) {
	var st TOTPStatus
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var rawMeta []byte
		err := tx.QueryRow(ctx, `
			SELECT metadata FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
		`, realmID, userID).Scan(&rawMeta)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		var meta totpMetadata
		_ = json.Unmarshal(rawMeta, &meta)
		st.Enabled = meta.Enabled
		st.Pending = !meta.Enabled
		if st.Enabled {
			_ = tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM mfa_recovery_codes
				WHERE realm_id = $1 AND user_id = $2 AND used_at IS NULL
			`, realmID, userID).Scan(&st.RemainingRecoveryCodes)
		}
		return nil
	})
	return st, err
}

func (r *PostgresMFARepository) GetPendingTOTPSecret(ctx context.Context, realmID, userID uuid.UUID) (string, error) {
	var secret string
	err := database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		var rawMeta []byte
		err := tx.QueryRow(ctx, `
			SELECT secret_data, metadata FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
		`, realmID, userID).Scan(&secret, &rawMeta)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrMFANotConfigured
			}
			return err
		}
		var meta totpMetadata
		_ = json.Unmarshal(rawMeta, &meta)
		if meta.Enabled {
			return ErrMFANotConfigured
		}
		return nil
	})
	return secret, err
}

func (r *PostgresMFARepository) DisableTOTP(ctx context.Context, realmID, userID uuid.UUID, auditEvent audit.Event) error {
	return database.WithinRealmTx(ctx, r.pool, realmID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			DELETE FROM user_credentials
			WHERE realm_id = $1 AND user_id = $2 AND type = 'totp'
		`, realmID, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM mfa_recovery_codes
			WHERE realm_id = $1 AND user_id = $2
		`, realmID, userID); err != nil {
			return err
		}
		if r.auditSvc != nil {
			auditEvent.RealmID = &realmID
			auditEvent.ResourceID = userID.String()
			return r.auditSvc.RecordTx(ctx, tx, auditEvent)
		}
		return nil
	})
}

// MFAService handles TOTP enrollment, activation, anti-replay verification, and recovery codes.
type MFAService struct {
	repo     MFARepository
	cipher   *crypto.EnvelopeCipher
	auditSvc *audit.Service
	now      func() time.Time
}

// NewMFAService constructs an MFAService.
func NewMFAService(repo MFARepository, cipher *crypto.EnvelopeCipher, auditSvc *audit.Service) *MFAService {
	return &MFAService{
		repo:     repo,
		cipher:   cipher,
		auditSvc: auditSvc,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// EnrollTOTP generates a new encrypted TOTP secret in pending state.
func (s *MFAService) EnrollTOTP(ctx context.Context, rl realm.Realm, userID uuid.UUID, accountName string) (TOTPEnrollment, error) {
	if s.cipher == nil {
		return TOTPEnrollment{}, errors.New("envelope cipher required")
	}
	if accountName == "" {
		accountName = userID.String()
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      rl.DisplayName,
		AccountName: accountName,
	})
	if err != nil {
		return TOTPEnrollment{}, fmt.Errorf("generate totp key: %w", err)
	}

	enc, err := s.cipher.Encrypt(userTOTPPurpose, totpAAD(rl.ID, userID), []byte(key.Secret()))
	if err != nil {
		return TOTPEnrollment{}, err
	}
	encB64 := base64.StdEncoding.EncodeToString(enc)

	ev := audit.Event{
		EventType:    "auth.mfa.totp.enrolled",
		ActorType:    "user",
		ActorID:      &userID,
		ResourceType: "user_credential",
		Outcome:      audit.OutcomeSuccess,
	}
	if err := s.repo.SavePendingTOTP(ctx, rl.ID, userID, encB64, ev); err != nil {
		return TOTPEnrollment{}, err
	}
	return TOTPEnrollment{
		Secret:          key.Secret(),
		ProvisioningURI: key.URL(),
	}, nil
}

// ConfirmTOTP verifies the first TOTP code, enables TOTP, and returns 10 single-use recovery codes once.
func (s *MFAService) ConfirmTOTP(ctx context.Context, rl realm.Realm, userID uuid.UUID, code string) ([]string, error) {
	var matchedStep int64
	err := s.repo.GetTOTPForUpdate(ctx, rl.ID, userID, func(secretEncB64 string, _ totpMetadata) (*totpMetadata, error) {
		secret, err := s.decryptSecret(rl.ID, userID, secretEncB64)
		if err != nil {
			return nil, err
		}
		step, ok := matchTOTPStep(secret, code, s.now())
		if !ok {
			return nil, ErrInvalidMFACode
		}
		matchedStep = step
		return nil, nil
	})
	if err != nil {
		return nil, err
	}

	rawCodes := make([]string, recoveryCodeCount)
	hashes := make([]string, recoveryCodeCount)
	for i := range recoveryCodeCount {
		raw, err := generateRecoveryCode()
		if err != nil {
			return nil, err
		}
		rawCodes[i] = raw
		hashes[i] = hashRecoveryCode(raw)
	}

	ev := audit.Event{
		EventType:    "auth.mfa.totp.enabled",
		ActorType:    "user",
		ActorID:      &userID,
		ResourceType: "user_credential",
		Outcome:      audit.OutcomeSuccess,
	}
	meta := totpMetadata{Enabled: true, LastTimestep: matchedStep}
	if err := s.repo.ActivateTOTPAndSaveRecoveryCodes(ctx, rl.ID, userID, meta, hashes, ev); err != nil {
		return nil, err
	}
	return rawCodes, nil
}

// VerifyTOTP validates a TOTP code and prevents reusing a code within the same or earlier timestep.
func (s *MFAService) VerifyTOTP(ctx context.Context, realmID, userID uuid.UUID, code string) error {
	return s.repo.GetTOTPForUpdate(ctx, realmID, userID, func(secretEncB64 string, meta totpMetadata) (*totpMetadata, error) {
		if !meta.Enabled {
			return nil, ErrMFANotConfigured
		}
		secret, err := s.decryptSecret(realmID, userID, secretEncB64)
		if err != nil {
			return nil, err
		}
		step, ok := matchTOTPStep(secret, code, s.now())
		if !ok {
			return nil, ErrInvalidMFACode
		}
		if step <= meta.LastTimestep {
			return nil, ErrMFACodeReused
		}
		updated := totpMetadata{Enabled: true, LastTimestep: step}
		return &updated, nil
	})
}

// ConsumeRecoveryCode validates and atomically consumes a single-use backup code.
func (s *MFAService) ConsumeRecoveryCode(ctx context.Context, realmID, userID uuid.UUID, rawCode string) error {
	ev := audit.Event{
		EventType:    "auth.mfa.recovery_code.used",
		ActorType:    "user",
		ActorID:      &userID,
		ResourceType: "mfa_recovery_code",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.ConsumeRecoveryCode(ctx, realmID, userID, hashRecoveryCode(rawCode), ev)
}

// Status returns whether TOTP is active or pending enrollment and remaining recovery codes.
func (s *MFAService) Status(ctx context.Context, realmID, userID uuid.UUID) (TOTPStatus, error) {
	return s.repo.GetTOTPStatus(ctx, realmID, userID)
}

// PendingEnrollment decrypts an active pending TOTP secret so the onboarding QR/secret can be displayed safely.
func (s *MFAService) PendingEnrollment(ctx context.Context, rl realm.Realm, userID uuid.UUID, accountName string) (TOTPEnrollment, error) {
	if s.cipher == nil {
		return TOTPEnrollment{}, errors.New("envelope cipher required")
	}
	encB64, err := s.repo.GetPendingTOTPSecret(ctx, rl.ID, userID)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	secret, err := s.decryptSecret(rl.ID, userID, encB64)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	if accountName == "" {
		accountName = userID.String()
	}
	issuer := rl.DisplayName
	if issuer == "" {
		issuer = rl.Slug
	}
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	uri := fmt.Sprintf("otpauth://totp/%s:%s?%s",
		url.PathEscape(issuer),
		url.PathEscape(accountName),
		q.Encode(),
	)
	return TOTPEnrollment{
		Secret:          secret,
		ProvisioningURI: uri,
	}, nil
}

// DisableTOTP removes TOTP and backup codes for userID in rl.
func (s *MFAService) DisableTOTP(ctx context.Context, rl realm.Realm, userID uuid.UUID) error {
	ev := audit.Event{
		EventType:    "auth.mfa.totp.disabled",
		ActorType:    "user",
		ActorID:      &userID,
		ResourceType: "user_credential",
		Outcome:      audit.OutcomeSuccess,
	}
	return s.repo.DisableTOTP(ctx, rl.ID, userID, ev)
}

// RenderQRPNG encodes an otpauth:// provisioning URI into a PNG QR code image.
func RenderQRPNG(provisioningURI string, size int) ([]byte, error) {
	if size <= 0 || size > 512 {
		size = 200
	}
	key, err := otp.NewKeyFromURL(provisioningURI)
	if err != nil {
		return nil, fmt.Errorf("parse otpauth url: %w", err)
	}
	img, err := key.Image(size, size)
	if err != nil {
		return nil, fmt.Errorf("render totp qr: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("encode qr png: %w", err)
	}
	return buf.Bytes(), nil
}

func (s *MFAService) decryptSecret(realmID, userID uuid.UUID, encB64 string) (string, error) {
	rawEnc, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}
	plain, err := s.cipher.Decrypt(userTOTPPurpose, totpAAD(realmID, userID), rawEnc)
	if err != nil {
		return "", fmt.Errorf("decrypt totp secret: %w", err)
	}
	return string(plain), nil
}

func totpAAD(realmID, userID uuid.UUID) []byte {
	return []byte("realm:" + realmID.String() + ":user:" + userID.String())
}

func matchTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	curStep := now.Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		stepTime := time.Unix((curStep+offset)*30, 0).UTC()
		expected, err := totp.GenerateCodeCustom(secret, stepTime, totp.ValidateOpts{
			Period:    30,
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return curStep + offset, true
		}
	}
	return 0, false
}

func generateRecoveryCode() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // unambiguous base32-like
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var out [14]byte
	pos := 0
	for i, b := range buf {
		if i > 0 && i%4 == 0 {
			out[pos] = '-'
			pos++
		}
		out[pos] = alphabet[int(b)%len(alphabet)]
		pos++
	}
	return string(out[:]), nil
}

func hashRecoveryCode(raw string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(raw), "-", ""), " ", ""))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}
