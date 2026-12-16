package identra

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"time"
)

// AssertionType is the client_assertion_type of private_key_jwt.
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// #region assertion
// ClientAssertion signs a private_key_jwt assertion as Identra requires it:
//   - header: alg ES256, typ client-authentication+jwt and the kid of a registered client_auth key;
//   - iss = sub = client_id, aud = the realm issuer (one string, never the token URL);
//   - at most 60 seconds of validity and a jti that is never reused, not even on a retry.
func ClientAssertion(key *ecdsa.PrivateKey, kid, clientID, issuer string, now time.Time) (string, error) {
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{"ES256", "client-authentication+jwt", kid}
	claims := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Jti string `json:"jti"`
	}{clientID, clientID, issuer, now.Unix(), now.Add(60 * time.Second).Unix(), RandomID()}
	return SignES256(key, header, claims)
}

// #endregion assertion

// #region dpop
// DPoPProof signs a DPoP proof (RFC 9449) with the application's DPoP key, which is never
// registered with Identra and must differ from the client_auth and http_signature keys.
//   - htu is scheme://authority/path of the request, without query or fragment;
//   - nonce is the value of the DPoP-Nonce header, after a use_dpop_nonce challenge (token endpoint);
//   - accessToken adds ath = base64url(SHA-256(token)), required when presenting a token.
func DPoPProof(key *ecdsa.PrivateKey, method, htu, nonce, accessToken string, now time.Time) (string, error) {
	header := struct {
		Alg string    `json:"alg"`
		Typ string    `json:"typ"`
		JWK PublicJWK `json:"jwk"`
	}{"ES256", "dpop+jwt", JWKOf(&key.PublicKey, "")}
	claims := struct {
		Jti   string `json:"jti"`
		Htm   string `json:"htm"`
		Htu   string `json:"htu"`
		Iat   int64  `json:"iat"`
		Ath   string `json:"ath,omitempty"`
		Nonce string `json:"nonce,omitempty"`
	}{Jti: RandomID(), Htm: method, Htu: htu, Iat: now.Unix(), Nonce: nonce}
	if accessToken != "" {
		claims.Ath = AccessTokenHash(accessToken)
	}
	return SignES256(key, header, claims)
}

// AccessTokenHash is the DPoP ath claim: base64url(SHA-256(access token)).
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return b64.EncodeToString(sum[:])
}

// #endregion dpop
