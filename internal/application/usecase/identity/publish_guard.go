package identity

import (
	"context"
	"fmt"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	identityentity "github.com/DiogoBrazil/identra/internal/domain/entities/identity"
	realmentity "github.com/DiogoBrazil/identra/internal/domain/entities/realm"
)

// SchemaReferenceGuard returns a PublishGuard that refuses a schema which removes an attribute,
// makes it sensitive, or changes it to an incompatible type while realm claims, password recovery,
// or client claim mappings still reference it.
func SchemaReferenceGuard(realmUC inbound.RealmReader, clientUC inbound.ClientUseCase) PublishGuard {
	return func(ctx context.Context, realmID uuid.UUID, next identityentity.SchemaDefinition) error {
		rl, err := realmUC.GetByID(ctx, realmID)
		if err != nil {
			return err
		}
		for claimName, attr := range rl.Settings.StandardClaims {
			std, _ := realmentity.LookupStandardClaim(claimName)
			if _, err := next.ClaimSource(attr, std.AttributeTypes); err != nil {
				return fmt.Errorf("realm claim %s still uses attribute %q: %w", claimName, attr, err)
			}
		}
		if a := rl.Settings.RecoveryEmailAttribute; a != "" {
			ok := false
			for _, d := range next.Attributes {
				ok = ok || (d.Name == a && d.Type == identityentity.TypeEmail)
			}
			if !ok {
				return fmt.Errorf("e-mail verification and password recovery still use e-mail attribute %q", a)
			}
		}
		const page = 100
		for offset := 0; ; offset += page {
			clients, err := clientUC.List(ctx, realmID, page, offset)
			if err != nil {
				return err
			}
			for _, c := range clients {
				for _, m := range c.Settings.ClaimMappings {
					if _, err := next.CustomClaimSource(m.SourceAttribute, rl.Settings.RecoveryEmailAttribute); err != nil {
						return fmt.Errorf("client %s maps attribute %q to claim %s: %w", c.ClientID, m.SourceAttribute, m.TargetClaim, err)
					}
				}
			}
			if len(clients) < page {
				return nil
			}
		}
	}
}
