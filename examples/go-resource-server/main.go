// Command api is a resource server protected by Identra: it accepts only DPoP-bound access tokens
// issued by the configured identity domain to the configured audience.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"example.com/identra-examples/go-resource-server/auth"
)

// #region main
func main() {
	loadDotEnv(".env")
	issuer := mustEnv("IDENTRA_ISSUER")
	httpClient := &http.Client{Timeout: 10 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	jwksURI, err := auth.Discover(ctx, httpClient, issuer)
	cancel()
	if err != nil {
		log.Fatalf("discovery: %v", err)
	}

	validator := &auth.Config{
		Issuer:         issuer,
		Audience:       mustEnv("API_AUDIENCE"),
		AllowedClients: strings.Fields(os.Getenv("API_ALLOWED_CLIENTS")),
		PublicOrigin:   strings.TrimRight(mustEnv("API_PUBLIC_ORIGIN"), "/"),
		Keys:           &auth.JWKS{URI: jwksURI, Client: httpClient},
		Replay:         &auth.MemoryReplayStore{},
	}

	mux := http.NewServeMux()
	// Any authenticated user of the domain.
	mux.Handle("GET /api/me", validator.Middleware(http.HandlerFunc(me)))
	// Only tokens that carry the orders:read scope.
	mux.Handle("GET /api/orders", validator.Middleware(auth.RequireScope("orders:read", http.HandlerFunc(orders))))

	addr := envOr("API_ADDR", "127.0.0.1:8090")
	log.Printf("API listening on %s (public origin %s, audience %s)", addr, validator.PublicOrigin, validator.Audience)
	srv := &http.Server{Addr: addr, Handler: cors(strings.Fields(os.Getenv("API_CORS_ORIGINS")), mux), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// #endregion main

// #region handlers
func me(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	writeJSON(w, map[string]any{
		"user_id":   p.Subject,  // stable Identra user id: use it as the key of YOUR records
		"client_id": p.ClientID, // which application obtained the token
		"scopes":    p.Scopes,
		"claims":    p.Claims,
	})
}

func orders(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	writeJSON(w, map[string]any{"owner": p.Subject, "orders": []map[string]any{{"id": "ord_1001", "total": 129.9}}})
}

// #endregion handlers

// #region cors
// cors answers the browser preflight for the SPA origins. Credentials are not needed: the token
// travels in the Authorization header. WWW-Authenticate is exposed so the SPA can read challenges.
func cors(origins []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && slices.Contains(origins, origin) {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Add("Vary", "Origin")
			h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, DPoP-Nonce")
			if r.Method == http.MethodOptions {
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
				h.Set("Access-Control-Allow-Headers", "Authorization, DPoP, Content-Type")
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// #endregion cors

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("%s is required (see .env.example)", k)
	}
	return v
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
