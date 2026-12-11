package database

import (
	"context"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
)

func TestWithinRealmTxRejectsNilRealm(t *testing.T) {
	err := WithinRealmTx(context.Background(), nil, uuid.Nil(), func(pgx.Tx) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected error when realmID is uuid.Nil()")
	}
}
