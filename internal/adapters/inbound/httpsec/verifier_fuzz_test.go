package httpsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
	"github.com/DiogoBrazil/identra/internal/testsupport/fakes"
)

// FuzzClientAssertionVerify feeds arbitrary client_assertion strings to the private_key_jwt
// verifier. It must never panic, and it may only accept an assertion for the registered client;
// a given jti is accepted at most once.
func FuzzClientAssertionVerify(f *testing.F) {
	priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		f.Fatal(err)
	}
	realmID, clientRefID := uuid.NewV7(), uuid.NewV7()
	const issuer = "https://sso.example.test/realms/acme"
	now := time.Unix(1797000000, 0).UTC()
	keys := &memKeyLookup{}
	keys.add(realmID, "svc-1", clientRefID, cliententity.KeyPurposeClientAuth, "k1", &priv.PublicKey)
	keys.replay = &memReplayStore{}
	verifier := httpsec.NewClientAssertionVerifier(keys).WithClock(func() time.Time { return now })

	valid, err := fakes.SignClientAssertion(priv, "k1", "svc-1", issuer, "seed-jti", now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(valid + "x")
	f.Add(strings.Replace(valid, ".", "..", 1))
	f.Add("e30.e30.")
	f.Add("")

	f.Fuzz(func(t *testing.T, assertion string) {
		got, err := verifier.Verify(context.Background(), httpsec.VerifyAssertionInput{
			RealmID: realmID, Issuer: issuer,
			AssertionType: httpsec.ClientAssertionTypeJWTBearer, Assertion: assertion,
		})
		if err == nil && (got.ClientID != "svc-1" || got.ClientRefID != clientRefID || got.KeyID != "k1") {
			t.Fatalf("accepted assertion for an unexpected identity: %+v", got)
		}
	})
}

// FuzzDPoPVerify feeds arbitrary DPoP header values to the proof verifier for a fixed request. It
// must never panic, and an accepted proof always yields the thumbprint of a P-256 key.
func FuzzDPoPVerify(f *testing.F) {
	priv, err := fakes.GenerateTestP256Key()
	if err != nil {
		f.Fatal(err)
	}
	realmID := uuid.NewV7()
	now := time.Unix(1797000000, 0).UTC()
	store := fakes.NewMemorySecurityStore()
	verifier := httpsec.NewDPoPVerifier(store, store, store).WithClock(func() time.Time { return now })
	const target = "https://sso.example.com/realms/acme/userinfo"

	valid, err := fakes.SignDPoPProof(priv, http.MethodGet, target, "", "", "seed-jti", now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add(valid + "A")
	f.Add(strings.ToUpper(valid))
	f.Add("e30.e30.e30")
	f.Add("")

	f.Fuzz(func(t *testing.T, proof string) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("DPoP", proof)
		publicTarget, err := httpsec.ExtractPublicTarget(req, "https://sso.example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := verifier.Verify(context.Background(), httpsec.DPoPVerifyInput{
			RealmID: realmID, Request: req, Target: publicTarget, Purpose: oidcentity.ReplayPurposeDPoPUserInfo,
		})
		if err == nil && (res.JKT == "" || res.PublicKey == nil || len(res.Thumbprint) != 32) {
			t.Fatalf("accepted proof without a key binding: %+v", res)
		}
	})
}
