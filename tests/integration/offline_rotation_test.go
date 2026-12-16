package integration

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	notifyusecase "github.com/DiogoBrazil/identra/internal/application/usecase/notify"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	authentity "github.com/DiogoBrazil/identra/internal/domain/entities/auth"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	notify "github.com/DiogoBrazil/identra/internal/domain/entities/notify"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

type brokenSchema struct{ *postgres.IdentityRepository }

func (b brokenSchema) GetPublishedSchema(context.Context, uuid.UUID) (identityentity.SchemaVersion, error) {
	return identityentity.SchemaVersion{}, fmt.Errorf("offline")
}

type changeDuringMFAStatus struct {
	inbound.MFAUseCase
	change func()
}

func (i changeDuringMFAStatus) Status(c context.Context, r, u uuid.UUID) (authentity.TOTPStatus, error) {
	i.change()
	return i.MFAUseCase.Status(c, r, u)
}

// Requires an isolated database since rotation changes all realms at once.
func TestOfflineRotation(t *testing.T) {
	if os.Getenv("IDENTRA_ROTATION_DATABASE_URL") == "" || os.Getenv("IDENTRA_ROTATION_MIGRATOR_DATABASE_URL") == "" {
		t.Skip("dedicated rotation database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	if err := database.Migrate(ctx, os.Getenv("IDENTRA_ROTATION_MIGRATOR_DATABASE_URL")); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, os.Getenv("IDENTRA_ROTATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	key := []byte("0123456789abcdef0123456789abcdef")
	tx := postgres.NewTxManager(pool)
	cipher, _ := cryptoadapter.NewEnvelopeCipher(key)
	auditor := auditusecase.NewService(postgres.NewAuditRepository(pool))
	realms := realmusecase.NewService(postgres.NewRealmRepository(pool), cryptoadapter.NewES256KeyGenerator(cipher), tx, auditor, nil)
	r, err := realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "audit-rm-" + uuid.NewV4().String()[:8], DisplayName: "Rotation"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	low := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 8192, Time: 1, Threads: 1, KeyLen: 32}, 2)
	high := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{MemoryKiB: 16384, Time: 1, Threads: 1, KeyLen: 32}, 2)
	repo := postgres.NewIdentityRepository(pool)
	newIDs := func(k []byte) *identityusecase.Service {
		return identityusecase.NewService(repo, low, cryptoadapter.NewHKDFIndexHasher(k), tx, auditor, nil, nil)
	}
	ids := newIDs(key)
	draft, e := ids.CreateSchemaDraft(ctx, r.ID, nil, identityentity.SchemaDefinition{Attributes: []identityentity.AttributeDefinition{
		{Name: "code", Label: "Code", Type: identityentity.TypeString, Required: true, Sensitive: true, Unique: true, LoginIdentifier: true},
		{Name: "email", Label: "Email", Type: identityentity.TypeEmail},
		{Name: "newsletter", Label: "News", Type: identityentity.TypeBoolean, EditableByUser: true},
	}})
	check(e)
	_, _, e = ids.PublishSchema(ctx, r.ID, nil, draft.VersionNumber)
	check(e)
	const pwd = "Synthetic-original-1234"
	u, e := ids.CreateUserWithOptions(ctx, r.ID, "test", nil, map[string]any{"code": "abc123", "email": "a@example.test", "newsletter": true}, pwd, inbound.CreateUserOptions{EmailVerified: true})
	check(e)
	_, e = ids.LookupByLoginIdentifier(ctx, r.ID, "abc123")
	check(e)
	_, e = ids.CreateUser(ctx, r.ID, "test", nil, map[string]any{"code": "abc123"}, "")
	if e == nil {
		t.Fatal("duplicate before")
	}
	normal, e := ids.ListUsers(ctx, r.ID, 25, 0, true)
	check(e)
	broken := identityusecase.NewService(brokenSchema{repo}, low, cryptoadapter.NewHKDFIndexHasher(key), tx, auditor, nil, nil)
	raw, e := broken.ListUsers(ctx, r.ID, 25, 0, true)
	if e == nil || raw != nil || normal[0].Attributes["code"] != "[SENSITIVE]" {
		t.Fatal("unsafe list")
	}
	_, e = realms.Create(ctx, nil, inbound.CreateRealmParams{Slug: "other-" + uuid.NewV4().String()[:8], DisplayName: "Other"})
	check(e)
	for j := range 256 {
		_, e = ids.CreateUser(ctx, r.ID, "test", nil, map[string]any{"code": fmt.Sprintf("z%d", j)}, "")
		check(e)
	}
	mfaRepo := postgres.NewMFARepository(pool)
	mfa := authusecase.NewMFAService(mfaRepo, cipher, cryptoadapter.NewOTPProvider(), tx, nil, nil, nil)
	first, e := mfa.EnrollTOTP(ctx, r, u.ID, "user")
	check(e)
	code, e := totp.GenerateCode(first.Secret, time.Now())
	check(e)
	_, e = mfa.ConfirmTOTP(ctx, r, u.ID, code, nil)
	check(e)
	second, e := mfa.EnrollTOTP(ctx, r, u.ID, "user")
	check(e)
	_, e = mfa.PendingEnrollment(ctx, r, u.ID, "user")
	check(e)
	{
		ar := postgres.NewAuthRepository(pool)
		sid := uuid.NewV7()
		r.Settings.RecoveryEmailAttribute = ""
		changed := false
		check(database.WithinRealmTx(ctx, pool, r.ID, func(q pgx.Tx) error {
			_, e := q.Exec(ctx, `INSERT INTO user_sessions(id,realm_id,user_id,session_token_hash,csrf_token_hash,expires_at,idle_expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '5 minutes',now()+interval '5 minutes')`, sid, r.ID, u.ID, []byte(sid.String()), []byte("csrf"))
			return e
		}))
		old, e := ar.GetPasswordCredential(ctx, r.ID, u.ID)
		check(e)
		replacement, e := high.Hash(ctx, "Synthetic-replacement-1234")
		check(e)
		deps := authusecase.ServiceDeps{Repo: ar, Identity: ids, Hasher: high, Tx: tx, Audit: auditor, MFA: changeDuringMFAStatus{mfa, func() {
			_, e := ar.ChangePassword(ctx, r.ID, u.ID, sid, old, replacement)
			check(e)
			h, e := ar.GetPasswordCredential(ctx, r.ID, u.ID)
			check(e)
			if h != replacement {
				t.Fatal("change failed")
			}
			changed = true
		}}}
		_, e = authusecase.NewService(deps).AuthenticatePassword(ctx, r, "abc123", pwd, "", "")
		if !errors.Is(e, authentity.ErrInvalidCredentials) || !changed {
			t.Fatalf("rehash conflict: %v", e)
		}
		h, e := ar.GetPasswordCredential(ctx, r.ID, u.ID)
		check(e)
		if h != replacement {
			t.Fatal("stale hash restored")
		}
	}
	out := postgres.NewOutboxRepository(pool)
	sender := &recordingSender{}
	a := notifyusecase.NewService(out, cipher, sender)
	check(a.EnqueueEmailVerification(ctx, r.ID, "check@example.test", "https://example.test", "Test", "pt-BR", true))
	initialUser, e := ids.LookupByLoginIdentifier(ctx, r.ID, "z0")
	check(e)
	initial, e := mfa.EnrollTOTP(ctx, r, initialUser.ID, "new")
	check(e)
	adm := credentialTestAdmin(t, ctx, pool, true)
	aad := []byte("admin:" + adm.String())
	enc, e := cipher.Encrypt("admin_totp_secret", aad, []byte("synthetic"))
	check(e)
	check(postgres.NewAdminRepository(pool).SavePendingTOTP(ctx, adm, enc))
	activeAdmin := credentialTestAdmin(t, ctx, pool, true)
	activeAAD := []byte("admin:" + activeAdmin.String())
	activeSecret, e := cipher.Encrypt("admin_totp_secret", activeAAD, []byte("active"))
	check(e)
	_, e = pool.Exec(ctx, "UPDATE administrators SET totp_secret_enc=$1 WHERE id=$2", activeSecret, activeAdmin)
	check(e)
	key2 := []byte("1123456789abcdef0123456789abcdef")
	c2, e := cryptoadapter.NewEnvelopeCipher(key2)
	check(e)
	ks := postgres.NewKeyStoreRepository(pool)
	rotate := func() error { return ks.RotateMasterKey(ctx, cipher, c2, cryptoadapter.NewHKDFIndexHasher(key2)) }
	// Seed an active PostgreSQL rate-limit bucket under the old MASTER_KEY before rotation.
	rlOld, e := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{
		Pool:   pool,
		Hasher: ratelimit.NewKeyHasher(key),
	})
	check(e)
	decPreRot, e := rlOld.Allow(ctx, outbound.PolicyAuthLoginFail, r.ID,
		outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "abc123"},
	)
	check(e)
	if !decPreRot.Allowed {
		t.Fatal("pre-rotation rate limit allow unexpectedly denied")
	}
	// Force failure in the last stage, then verify old keys and rate_limit_buckets survive rollback.
	jobID := uuid.NewV7()
	check(out.Enqueue(ctx, notify.OutboxItem{ID: jobID, Channel: "smtp", Template: "email_verification", RecipientEnc: []byte{1}, PayloadEnc: []byte{2}, NextAttemptAt: time.Now()}))
	if rotate() == nil {
		t.Fatal("invalid global job did not abort rotation")
	}
	var bucketsAfterAbort int
	check(pool.QueryRow(ctx, "SELECT COUNT(*) FROM rate_limit_buckets").Scan(&bucketsAfterAbort))
	if bucketsAfterAbort == 0 {
		t.Fatal("aborted rotation unexpectedly purged rate_limit_buckets")
	}
	_, e = ids.LookupByLoginIdentifier(ctx, r.ID, "abc123")
	check(e)
	aadJob := notify.OutboxAAD(nil, jobID)
	recipient, e := cipher.Encrypt(notify.OutboxPurpose, aadJob, []byte("global@example.test"))
	check(e)
	payload, e := cipher.Encrypt(notify.OutboxPurpose, aadJob, []byte("{}"))
	check(e)
	check(database.WithinGlobalNotifyTx(ctx, pool, func(q pgx.Tx) error {
		_, err := q.Exec(ctx, "UPDATE notification_outbox SET recipient_enc=$1,payload_enc=$2 WHERE id=$3", recipient, payload, jobID)
		return err
	}))
	check(rotate())
	// Committed rotation must atomically purge unreachable old-key HMAC rows in rate_limit_buckets,
	// and a limiter initialized with the new MASTER_KEY must operate cleanly immediately after.
	var bucketsAfterCommit int
	check(pool.QueryRow(ctx, "SELECT COUNT(*) FROM rate_limit_buckets").Scan(&bucketsAfterCommit))
	if bucketsAfterCommit != 0 {
		t.Fatalf("committed rotation left %d orphaned old-key rate_limit_buckets rows", bucketsAfterCommit)
	}
	rlNew, e := ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{
		Pool:   pool,
		Hasher: ratelimit.NewKeyHasher(key2),
	})
	check(e)
	decPostRot, e := rlNew.Allow(ctx, outbound.PolicyAuthLoginFail, r.ID,
		outbound.RateLimitSubject{Dimension: outbound.DimID, Key: "abc123"},
	)
	check(e)
	if !decPostRot.Allowed {
		t.Fatal("post-rotation rate limiter under new MASTER_KEY failed")
	}
	defer func() { check(ks.RotateMasterKey(ctx, c2, cipher, cryptoadapter.NewHKDFIndexHasher(key))) }()
	check(pool.QueryRow(ctx, "SELECT totp_pending_secret_enc FROM administrators WHERE id=$1", adm).Scan(&enc))
	_, e = c2.Decrypt("admin_totp_secret", aad, enc)
	check(e)
	check(pool.QueryRow(ctx, "SELECT totp_secret_enc FROM administrators WHERE id=$1", activeAdmin).Scan(&activeSecret))
	_, e = c2.Decrypt("admin_totp_secret", activeAAD, activeSecret)
	check(e)
	afterMFA := authusecase.NewMFAService(mfaRepo, c2, cryptoadapter.NewOTPProvider(), tx, nil, nil, nil)
	enrolled, e := afterMFA.PendingEnrollment(ctx, r, initialUser.ID, "new")
	check(e)
	if enrolled.Secret != initial.Secret {
		t.Fatal("first enrollment changed")
	}
	pending, e := afterMFA.PendingEnrollment(ctx, r, u.ID, "user")
	check(e)
	if pending.Secret != second.Secret {
		t.Fatal("pending TOTP changed")
	}
	n, e := notifyusecase.NewService(out, c2, sender).ProcessBatch(ctx, 25)
	check(e)
	if n < 2 || !slices.Contains(sender.sent, "global@example.test") || !slices.Contains(sender.sent, "check@example.test") {
		t.Fatalf("delivered %d", n)
	}
	next := newIDs(key2)
	auth := authusecase.NewService(authusecase.ServiceDeps{Repo: postgres.NewAuthRepository(pool), Identity: next, Hasher: high, Tx: tx, Audit: auditor, MFA: afterMFA})
	if result, err := auth.AuthenticatePassword(ctx, r, "abc123", "Synthetic-replacement-1234", "", ""); !errors.Is(err, authentity.ErrMFARequired) || result.User.ID != u.ID {
		t.Fatalf("post-rotation authentication: %v", err)
	}
	check(mfaRepo.GetTOTPForUpdate(ctx, r.ID, u.ID, func(encoded string, meta authentity.TOTPMetadata) (*authentity.TOTPMetadata, error) {
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, err
		}
		val, err := c2.Decrypt(authentity.UserTOTPPurpose, []byte("realm:"+r.ID.String()+":user:"+u.ID.String()), raw)
		if err != nil || !meta.Enabled || string(val) != first.Secret {
			return nil, errors.New("active TOTP changed")
		}
		return nil, nil
	}))
	_, e = next.LookupByLoginIdentifier(ctx, r.ID, "abc123")
	check(e)
	r.Settings.RecoveryEmailAttribute = "email"
	change, err := next.UpdateUser(ctx, r, "test", nil, u.ID, u.Version, inbound.UserUpdate{Attributes: map[string]any{"email": "a@example.test"}})
	check(err)
	if change.VerificationNeeded || !change.User.EmailVerified() {
		t.Fatal("unchanged address lost verification")
	}
	change, err = next.UpdateUser(ctx, r, "test", nil, u.ID, change.User.Version, inbound.UserUpdate{Attributes: map[string]any{"email": "b@example.test"}})
	check(err)
	if !change.VerificationNeeded || change.User.EmailVerified() {
		t.Fatal("new address retained verification")
	}
	verified := true
	change, err = next.UpdateUser(ctx, r, "test", nil, u.ID, change.User.Version, inbound.UserUpdate{Attributes: map[string]any{"email": "c@example.test"}, EmailVerified: &verified})
	check(err)
	if change.VerificationNeeded || !change.User.EmailVerified() {
		t.Fatal("explicit verification lost")
	}
	_, e = next.LookupByLoginIdentifier(ctx, r.ID, "z255")
	check(e)
	_, e = next.CreateUser(ctx, r.ID, "test", nil, map[string]any{"code": "abc123"}, "")
	if !errors.Is(e, identityentity.ErrDuplicateAttribute) {
		t.Fatalf("duplicate: %v", e)
	}
}
