package httpsec

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/dunglas/httpsfv"
	"github.com/yaronf/httpsign"

	cliententity "github.com/DiogoBrazil/identra/internal/domain/entities/client"
	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

var ErrInvalidMessageSignature = errors.New("invalid management message signature")

// MessageSignatureVerifier verifies RFC 9421 management request signatures. Keys also consumes
// the signature nonce, so verification and replay protection share one connection.
type MessageSignatureVerifier struct {
	Keys ClientKeyLookup
}

// singleMember enforces canonical Structured Fields serialization in this profile.
// Round-tripping also rejects duplicate dictionary members and parameter names
// which a general-purpose Structured Fields parser can coalesce.
func singleMember(h http.Header, name string) (string, error) {
	lines := h.Values(name)
	if len(lines) != 1 || len(lines[0]) > 8192 {
		return "", ErrInvalidMessageSignature
	}
	dict, err := httpsfv.UnmarshalDictionary(lines)
	if err != nil || len(dict.Names()) != 1 {
		return "", ErrInvalidMessageSignature
	}
	canonical, err := httpsfv.Marshal(dict)
	if err != nil || canonical != lines[0] {
		return "", ErrInvalidMessageSignature
	}
	return dict.Names()[0], nil
}

func (v *MessageSignatureVerifier) Verify(r *http.Request, target oidcentity.RequestTarget, realmID uuid.UUID, clientID string) error {
	if v == nil || v.Keys == nil {
		return oidcentity.ErrPersistenceUnavailable
	}
	signature, err := singleMember(r.Header, "Signature")
	if err != nil {
		return err
	}
	input, err := singleMember(r.Header, "Signature-Input")
	if err != nil || signature != input || len(r.Trailer) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		return ErrInvalidMessageSignature
	}

	// The caller has stripped the realm prefix. Verify against the captured public URL.
	original, err := url.Parse(target.PublicHTU())
	if err != nil {
		return ErrInvalidMessageSignature
	}
	original.RawQuery = target.RawQuery
	signed := r.Clone(r.Context())
	signed.URL = original
	signed.Host = target.Authority
	signed.RequestURI = original.RequestURI()
	signed.Body = http.NoBody // signature verification reads headers only, digest verified separately

	details, err := httpsign.RequestDetails(input, signed)
	if err != nil || details.KeyID == nil || cliententity.ValidateKID(*details.KeyID) != nil ||
		details.Alg != "ecdsa-p256-sha256" || details.Tag == nil || *details.Tag != "identra-management" ||
		details.Nonce == nil || len(*details.Nonce) == 0 || len(*details.Nonce) > 256 ||
		details.Created == nil || details.Expires == nil || len(details.CustomParams) != 0 {
		return ErrInvalidMessageSignature
	}
	now := time.Now()
	lifetime := details.Expires.Sub(*details.Created)
	if lifetime <= 0 || lifetime > time.Minute || details.Created.After(now.Add(5*time.Second)) || !now.Before(details.Expires.Add(5*time.Second)) {
		return ErrInvalidMessageSignature
	}

	fields := httpsign.NewFields().AddHeaders("@method", "@scheme", "@authority", "@path", "@query", "authorization", "dpop")
	create := r.Method == "POST" && (r.URL.Path == "/api/v1/users" || r.URL.Path == "/api/v1/clients")
	hasBody := create || r.Method == "PATCH"
	if create {
		if len(r.Header.Values("Idempotency-Key")) != 1 || cliententity.ValidateKID(r.Header.Get("Idempotency-Key")) != nil {
			return ErrInvalidMessageSignature
		}
		fields.AddHeader("idempotency-key")
	}
	if len(r.Header.Values("If-Match")) > 0 {
		if len(r.Header.Values("If-Match")) != 1 {
			return ErrInvalidMessageSignature
		}
		fields.AddHeader("if-match")
	}
	if hasBody {
		digest, err := singleMember(r.Header, "Content-Digest")
		if err != nil || digest != "sha-256" || len(r.Header.Values("Content-Type")) != 1 {
			return ErrInvalidMessageSignature
		}
		fields.AddHeaders("content-type", "content-digest")
	} else if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Digest")) > 0 {
		return ErrInvalidMessageSignature
	}

	// The body is read and hashed before any database connection is taken, so a slow client
	// never holds a pooled connection. The digest is only trusted once the signature covering
	// the content-digest field verifies below.
	if hasBody {
		if err := httpsign.ValidateContentDigestHeader(r.Header.Values("Content-Digest"), &r.Body, []string{"sha-256"}, httpsign.NewDigestOptions().SetMaxBodySize(1<<20)); err != nil {
			return ErrInvalidMessageSignature
		}
	}

	keyID := *details.KeyID
	_, _, err = v.Keys.AcceptWithActiveKey(r.Context(), realmID, clientID, cliententity.KeyPurposeHTTPSignature, keyID, func(pub *ecdsa.PublicKey, clientRefID uuid.UUID) (oidcentity.ReplayItem, error) {
		cfg := httpsign.NewVerifyConfig().SetAllowedAlgs([]string{details.Alg}).SetAllowedTags([]string{"identra-management"}).SetKeyID(keyID).
			SetNotNewerThan(5 * time.Second).SetNotOlderThan(65 * time.Second).SetRejectExpired(false).
			SetSchemeFromRequest(func(*http.Request) string { return target.Scheme })
		verifier, err := httpsign.NewP256Verifier(*pub, cfg, *fields)
		if err != nil || httpsign.VerifyRequest(input, *verifier, signed) != nil {
			return oidcentity.ReplayItem{}, ErrInvalidMessageSignature
		}
		return oidcentity.ReplayItem{
			Purpose:   oidcentity.ReplayPurposeHTTPSignature,
			ScopeKey:  strings.Join([]string{clientRefID.String(), keyID}, "/"),
			TokenID:   *details.Nonce,
			ExpiresAt: details.Expires.Add(35 * time.Second),
		}, nil
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cliententity.ErrClientKeyNotFound), errors.Is(err, oidcentity.ErrReplayDetected), errors.Is(err, ErrInvalidMessageSignature):
		return ErrInvalidMessageSignature
	case errors.Is(err, oidcentity.ErrPersistenceUnavailable):
		return err
	default:
		return fmt.Errorf("%w: %v", oidcentity.ErrPersistenceUnavailable, err)
	}
}
