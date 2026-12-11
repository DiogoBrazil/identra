package key

import (
	"context"
	"testing"
	"time"
	"uuid"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

type fakeKeyRepo struct {
	keys []keyentity.RealmKeyMetadata
}

func (f *fakeKeyRepo) ListRealmKeys(_ context.Context, realmID uuid.UUID) ([]keyentity.RealmKeyMetadata, error) {
	var out []keyentity.RealmKeyMetadata
	for _, k := range f.keys {
		if k.RealmID == realmID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeKeyRepo) RotateRealmKey(_ context.Context, realmID uuid.UUID, newKey keyentity.GeneratedSigningKey, mode keyentity.RotationMode, _ time.Duration) (keyentity.RealmKeyMetadata, error) {
	for i := range f.keys {
		if f.keys[i].RealmID == realmID {
			if mode == keyentity.RotationEmergency {
				f.keys[i].Status = keyentity.StatusRevoked
			} else if f.keys[i].Status == keyentity.StatusActive {
				f.keys[i].Status = keyentity.StatusVerifyOnly
			}
		}
	}
	meta := keyentity.RealmKeyMetadata{
		ID:        uuid.NewV7(),
		RealmID:   realmID,
		KID:       newKey.KID,
		Algorithm: newKey.Algorithm,
		Status:    keyentity.StatusActive,
		PublicJWK: newKey.PublicJWK,
		CreatedAt: time.Now().UTC(),
	}
	f.keys = append(f.keys, meta)
	return meta, nil
}

func TestKeyServiceRotatesAndAuditsAtomically(t *testing.T) {
	cipher, _ := cryptoadapter.NewEnvelopeCipher([]byte("0123456789abcdef0123456789abcdef"))
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	repo := &fakeKeyRepo{}
	tx := &fakes.TxManager{}
	auditRepo := &fakes.AuditRepository{}
	auditUC := auditusecase.NewService(auditRepo)
	svc := NewService(repo, nil, keyGen, tx, auditUC)

	realmID := uuid.NewV7()
	actorID := uuid.NewV7()

	meta, err := svc.RotateRealmKey(context.Background(), realmID, &actorID, keyentity.RotationPeriodic, time.Hour)
	if err != nil {
		t.Fatalf("RotateRealmKey: %v", err)
	}
	if meta.KID == "" || meta.Status != keyentity.StatusActive {
		t.Fatalf("unexpected key metadata: %+v", meta)
	}
	if len(tx.Calls) != 1 {
		t.Fatalf("expected 1 tx call, got %v", tx.Calls)
	}
	if len(auditRepo.Events) != 1 || auditRepo.Events[0].EventType != "signing_key.rotated" {
		t.Fatalf("expected signing_key.rotated audit event, got %+v", auditRepo.Events)
	}
}
