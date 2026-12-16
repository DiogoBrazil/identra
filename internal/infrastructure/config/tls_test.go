package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfSignedPEM(t *testing.T, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "identra-1"}, DNSNames: []string{"identra-1"},
		NotBefore: notAfter.Add(-48 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestLoadListenerTLSCertificate(t *testing.T) {
	validCert, validKey := selfSignedPEM(t, time.Now().Add(24*time.Hour))
	expiredCert, expiredKey := selfSignedPEM(t, time.Now().Add(-time.Hour))
	otherCert, _ := selfSignedPEM(t, time.Now().Add(24*time.Hour))
	files := map[string][]byte{
		"/tls/cert.pem": validCert, "/tls/key.pem": validKey,
		"/tls/expired.pem": expiredCert, "/tls/expired.key": expiredKey,
		"/tls/other.pem": otherCert, "/tls/garbage.pem": []byte("not pem"),
	}
	read := func(path string) ([]byte, error) {
		if b, ok := files[path]; ok {
			return b, nil
		}
		return nil, errors.New("no such file")
	}
	base := map[string]string{
		"PUBLIC_BASE_URL": "http://localhost:8080",
		"DATABASE_URL":    "postgres://identra_app:pw@db:5432/identra",
		"MASTER_KEY":      validBase64Key(),
	}
	with := func(cert, key string) map[string]string {
		env := cloneMap(base)
		if cert != "" {
			env["TLS_CERT_FILE"] = cert
		}
		if key != "" {
			env["TLS_KEY_FILE"] = key
		}
		return env
	}

	cfg, err := Load(mapEnv(base), read)
	if err != nil || cfg.TLSCertificate != nil {
		t.Fatalf("plain HTTP listener: cfg=%v err=%v", cfg, err)
	}
	cfg, err = Load(mapEnv(with("/tls/cert.pem", "/tls/key.pem")), read)
	if err != nil || cfg.TLSCertificate == nil || cfg.TLSCertFile != "/tls/cert.pem" {
		t.Fatalf("TLS listener: err=%v", err)
	}
	for name, tc := range map[string]struct{ cert, key, want string }{
		"certificate without key": {"/tls/cert.pem", "", "must be set together"},
		"key without certificate": {"", "/tls/key.pem", "must be set together"},
		"missing file":            {"/tls/missing.pem", "/tls/key.pem", "read TLS_CERT_FILE"},
		"not PEM":                 {"/tls/garbage.pem", "/tls/key.pem", "invalid TLS certificate"},
		"key of another cert":     {"/tls/other.pem", "/tls/key.pem", "invalid TLS certificate"},
		"expired certificate":     {"/tls/expired.pem", "/tls/expired.key", "expired"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(mapEnv(with(tc.cert, tc.key)), read); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
