// Package key implements application use cases for realm signing key inspection/rotation
// and offline master key rotation.
package key

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
	"github.com/DiogoBrazil/identra/internal/application/usecase/internal/txaudit"
	auditentity "github.com/DiogoBrazil/identra/internal/domain/entities/audit"
	keyentity "github.com/DiogoBrazil/identra/internal/domain/entities/key"
)

var _ inbound.KeyUseCase = (*Service)(nil)

// Service orchestrates realm signing key lifecycle and master key rotation.
type Service struct {
	repo    outbound.KeyStoreRepository
	rotator outbound.MasterKeyRotator
	keyGen  outbound.SigningKeyGenerator
	tx      outbound.TxManager
	audit   inbound.AuditUseCase
}

// NewService creates a key management Service.
func NewService(
	repo outbound.KeyStoreRepository,
	rotator outbound.MasterKeyRotator,
	keyGen outbound.SigningKeyGenerator,
	tx outbound.TxManager,
	audit inbound.AuditUseCase,
) *Service {
	return &Service{
		repo:    repo,
		rotator: rotator,
		keyGen:  keyGen,
		tx:      tx,
		audit:   audit,
	}
}

func (s *Service) ListRealmKeys(ctx context.Context, realmID uuid.UUID) ([]keyentity.RealmKeyMetadata, error) {
	return s.repo.ListRealmKeys(ctx, realmID)
}

func (s *Service) RotateRealmKey(
	ctx context.Context,
	realmID uuid.UUID,
	actorID *uuid.UUID,
	mode keyentity.RotationMode,
	gracePeriod time.Duration,
) (keyentity.RealmKeyMetadata, error) {
	if mode != keyentity.RotationPeriodic && mode != keyentity.RotationEmergency {
		return keyentity.RealmKeyMetadata{}, fmt.Errorf("%w: mode must be periodic or emergency", keyentity.ErrInvalidRotation)
	}
	if gracePeriod < 0 || gracePeriod > keyentity.MaxGracePeriod {
		return keyentity.RealmKeyMetadata{}, fmt.Errorf("%w: grace_period_seconds must be 0..604800", keyentity.ErrInvalidRotation)
	}
	if mode == keyentity.RotationPeriodic && gracePeriod <= 0 {
		gracePeriod = 24 * time.Hour
	}

	newKey, err := s.keyGen.GenerateES256Key(realmID.String())
	if err != nil {
		return keyentity.RealmKeyMetadata{}, err
	}

	var created keyentity.RealmKeyMetadata
	run := func(txCtx context.Context) error {
		var err error
		created, err = s.repo.RotateRealmKey(txCtx, realmID, *newKey, mode, gracePeriod)
		if err != nil {
			return err
		}
		return txaudit.Record(txCtx, s.audit, auditentity.Event{
			RealmID:      &realmID,
			EventType:    "signing_key.rotated",
			ActorType:    auditentity.ActorAdministrator,
			ActorID:      actorID,
			ResourceType: "signing_key",
			ResourceID:   created.ID.String(),
			Outcome:      auditentity.OutcomeSuccess,
			Metadata:     map[string]any{"mode": string(mode), "kid": created.KID},
		})
	}
	err = txaudit.InRealm(ctx, s.tx, realmID, run)
	return created, err
}

func (s *Service) RotateMasterKey(ctx context.Context, oldCipher, newCipher outbound.EnvelopeCipher, hasher outbound.SensitiveIndexHasher) error {
	if s.rotator == nil {
		return errors.New("master key rotator is not configured")
	}
	return s.rotator.RotateMasterKey(ctx, oldCipher, newCipher, hasher)
}
