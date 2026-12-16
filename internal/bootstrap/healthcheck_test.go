package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DiogoBrazil/identra/internal/infrastructure/httpserver"
)

func writeServerCert(t *testing.T, dir, name string) (string, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".pem")
	if err := os.WriteFile(path, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, cert
}

// The TLS listener and the container healthcheck agree on the configured certificate: the probe
// verifies the chain and name, so it rejects any other certificate and a plain HTTP listener.
func TestHealthcheckVerifiesTheConfiguredListenerCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, cert := writeServerCert(t, dir, "identra-1")
	otherFile, _ := writeServerCert(t, dir, "identra-2")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httpserver.NewServer(ln.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	httpserver.EnableTLS(srv, cert)
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	t.Setenv("HTTP_ADDR", ln.Addr().String())
	t.Setenv("TLS_CERT_FILE", certFile)
	if err := RunHealthcheck(); err != nil {
		t.Fatalf("healthcheck against the configured certificate: %v", err)
	}
	t.Setenv("TLS_CERT_FILE", otherFile)
	if err := RunHealthcheck(); err == nil {
		t.Fatal("healthcheck trusted a certificate other than the configured one")
	}
	t.Setenv("TLS_CERT_FILE", "")
	if err := RunHealthcheck(); err == nil {
		t.Fatal("plain HTTP healthcheck succeeded against a TLS listener")
	}

	tlsClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MaxVersion: tls.VersionTLS11, InsecureSkipVerify: true}}} //nolint:gosec // asserts the listener refuses TLS < 1.2
	if resp, err := tlsClient.Get("https://" + ln.Addr().String() + "/healthz"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("listener accepted TLS 1.1")
	}
}
