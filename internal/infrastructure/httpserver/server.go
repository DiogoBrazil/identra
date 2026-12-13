package httpserver

import (
	"crypto/tls"
	"net/http"
	"time"
)

// NewServer creates an *http.Server configured with hardened timeouts.
func NewServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// EnableTLS makes srv serve TLS 1.2+ with cert; start it with ListenAndServeTLS("", "").
func EnableTLS(srv *http.Server, cert tls.Certificate) {
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
}
