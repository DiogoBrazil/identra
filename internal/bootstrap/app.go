// Package bootstrap is Identra's Composition Root: the sole package that wires
// concrete outbound adapters, application use cases, inbound adapters, workers, and servers.
package bootstrap

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	inboundhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http"
	adminhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/admin"
	authhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/auth"
	managementhttp "github.com/DiogoBrazil/identra/internal/adapters/inbound/http/management"
	"github.com/DiogoBrazil/identra/internal/adapters/inbound/httpsec"
	inboundoidc "github.com/DiogoBrazil/identra/internal/adapters/inbound/oidc"
	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/httpclient"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/imaging"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/mail"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/ratelimit"
	"github.com/DiogoBrazil/identra/internal/application/port/inbound"
	adminusecase "github.com/DiogoBrazil/identra/internal/application/usecase/admin"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	authusecase "github.com/DiogoBrazil/identra/internal/application/usecase/auth"
	clientusecase "github.com/DiogoBrazil/identra/internal/application/usecase/client"
	identityusecase "github.com/DiogoBrazil/identra/internal/application/usecase/identity"
	keyusecase "github.com/DiogoBrazil/identra/internal/application/usecase/key"
	maintenanceusecase "github.com/DiogoBrazil/identra/internal/application/usecase/maintenance"
	notifyusecase "github.com/DiogoBrazil/identra/internal/application/usecase/notify"
	realmusecase "github.com/DiogoBrazil/identra/internal/application/usecase/realm"
	"github.com/DiogoBrazil/identra/internal/infrastructure/config"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
	"github.com/DiogoBrazil/identra/internal/infrastructure/httpserver"
	"github.com/DiogoBrazil/identra/internal/infrastructure/telemetry"
	adminweb "github.com/DiogoBrazil/identra/web/admin"
	docsweb "github.com/DiogoBrazil/identra/web/docs"
)

// RunServe loads configuration, wires all dependencies, seeds the initial global admin if configured,
// starts background workers and HTTP/metrics listeners, and blocks until graceful shutdown.
// The CORS policy of the protocol endpoints fails closed when the repository cannot answer it.
var _ inboundoidc.OriginPolicy = (*postgres.OIDCRepository)(nil)

func RunServe() error {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return err
	}

	logger := telemetry.NewLogger(cfg.LogFormat, cfg.LogLevel, os.Stdout)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := database.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	// Outbound infrastructure & crypto adapters
	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(cfg.MasterKey)
	if err != nil {
		return err
	}
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{}, 0)
	keyGen := cryptoadapter.NewES256KeyGenerator(cipher)
	totpProvider := cryptoadapter.NewOTPProvider()
	indexHasher := cryptoadapter.NewHKDFIndexHasher(cfg.MasterKey)
	rateLimiter := ratelimit.NewMultiDimRateLimiter(ratelimit.RateLimitRule{}, ratelimit.RateLimitRule{}, ratelimit.RateLimitRule{})
	// Second-factor codes get their own, tighter per-user budget.
	// Administrator sign-in: per client IP and per e-mail, attempts of both steps counted together.
	adminLimiter := ratelimit.NewMultiDimRateLimiter(ratelimit.RateLimitRule{MaxAttempts: 20, Window: 5 * time.Minute}, ratelimit.RateLimitRule{MaxAttempts: 20, Window: 5 * time.Minute}, ratelimit.RateLimitRule{MaxAttempts: 10, Window: 5 * time.Minute})
	mfaLimiter := ratelimit.NewMultiDimRateLimiter(ratelimit.RateLimitRule{}, ratelimit.RateLimitRule{}, ratelimit.RateLimitRule{MaxAttempts: 5, Window: 5 * time.Minute})
	logoutDispatcher := httpclient.NewBackChannelLogoutDispatcher(cfg.Env != config.EnvProduction)

	// Outbound PostgreSQL repositories
	auditRepo := postgres.NewAuditRepository(pool)
	realmRepo := postgres.NewRealmRepository(pool)
	adminRepo := postgres.NewAdminRepository(pool)
	identityRepo := postgres.NewIdentityRepository(pool)
	clientRepo := postgres.NewClientRepository(pool)
	clientKeyRepo := postgres.NewClientPublicKeyRepository(pool)
	clientKeyValidator := cryptoadapter.NewClientPublicKeyValidator()
	secStore := postgres.NewSecurityStoreRepository(pool)
	keyRepo := postgres.NewKeyStoreRepository(pool)
	authRepo := postgres.NewAuthRepository(pool)
	mfaRepo := postgres.NewMFARepository(pool)
	actionTokenRepo := postgres.NewActionTokenRepository(pool)
	verificationRepo := postgres.NewVerificationTokenRepository(pool)

	// Core application use cases
	auditUC := auditusecase.NewService(auditRepo)
	realmUC := realmusecase.NewService(realmRepo, keyGen, txManager, auditUC, identityRepo,
		realmusecase.WithLogoSanitizer(imaging.NewLogoSanitizer()))
	adminUC := adminusecase.NewService(adminRepo, hasher, cipher, totpProvider, txManager, auditUC, adminLimiter)
	if err := EnsureBootstrapAdmin(ctx, adminUC, logger); err != nil {
		return err
	}
	clientUC := clientusecase.NewService(clientRepo, clientKeyRepo, clientKeyValidator, txManager, auditUC, identityRepo, clientusecase.WithCallbackPolicy(func(raw string) error {
		return httpclient.ValidateSafeCallbackURL(raw, cfg.Env != config.EnvProduction)
	}))
	keyUC := keyusecase.NewService(keyRepo, keyRepo, keyGen, txManager, auditUC)
	identityUC := identityusecase.NewService(
		identityRepo,
		hasher,
		indexHasher,
		txManager,
		auditUC,
		identityusecase.SchemaReferenceGuard(realmUC, clientUC),
		realmRepo,
	)

	// OIDC PostgreSQL repository (also serves as AuthFlowStore and LogoutNotifier)
	oidcRepo := postgres.NewOIDCRepository(postgres.OIDCRepositoryDeps{
		Pool:          pool,
		KeyGen:        keyGen,
		Clients:       clientUC,
		Audit:         auditUC,
		Dispatcher:    logoutDispatcher,
		PublicBaseURL: cfg.PublicBaseURL,
	})

	// Optional SMTP notification outbox worker
	var recoveryNotifier inbound.RecoveryNotifier
	var verificationNotifier inbound.VerificationNotifier
	if cfg.SMTP.Enabled() {
		sender, err := mail.NewSMTPSender(mail.SMTPConfig{
			Host:             cfg.SMTP.Host,
			Port:             cfg.SMTP.Port,
			Username:         cfg.SMTP.Username,
			Password:         cfg.SMTP.Password,
			From:             cfg.SMTP.From,
			TLSMode:          cfg.SMTP.TLSMode,
			AllowPrivateHost: cfg.SMTP.AllowPrivateHost,
		})
		if err != nil {
			return fmt.Errorf("configure SMTP: %w", err)
		}
		notifyUC := notifyusecase.NewService(postgres.NewOutboxRepository(pool), cipher, sender)
		recoveryNotifier = notifyUC
		verificationNotifier = notifyUC
		go notifyUC.Run(ctx, 5*time.Second, logger)
		logger.Info("password reset e-mail delivery enabled", "smtp_host", cfg.SMTP.Host, "smtp_tls", cfg.SMTP.TLSMode)
	}
	// Retention janitor: removes expired grants, sessions, action tokens and finished e-mail jobs.
	go maintenanceusecase.NewService(postgres.NewMaintenanceRepository(pool)).Run(ctx, 15*time.Minute, logger)

	// Auth, MFA, Recovery, and Verification use cases (all explicit constructor DI)
	mfaUC := authusecase.NewMFAService(mfaRepo, cipher, totpProvider, txManager, auditUC, mfaLimiter, oidcRepo)
	recoveryUC := authusecase.NewRecoveryService(authusecase.RecoveryDeps{
		Tokens:      actionTokenRepo,
		Identity:    identityUC,
		Hasher:      hasher,
		Notifier:    recoveryNotifier,
		RateLimiter: rateLimiter,
		Logout:      oidcRepo,
		Tx:          txManager,
		Audit:       auditUC,
		PublicBase:  cfg.PublicBaseURL,
	})
	verificationUC := authusecase.NewVerificationService(authusecase.VerificationDeps{
		Tokens:      verificationRepo,
		Identity:    identityUC,
		Hasher:      hasher,
		Notifier:    verificationNotifier,
		RateLimiter: rateLimiter,
		Tx:          txManager,
		Audit:       auditUC,
		PublicBase:  cfg.PublicBaseURL,
	})
	authUC := authusecase.NewService(authusecase.ServiceDeps{
		Repo:        authRepo,
		Identity:    identityUC,
		Hasher:      hasher,
		Tx:          txManager,
		Audit:       auditUC,
		RateLimiter: rateLimiter,
		Logout:      oidcRepo,
		MFA:         mfaUC,
		Verify:      verificationUC,
	})

	// Inbound HTTP handlers (all explicit constructor DI, zero setters)
	adminHandler := adminhttp.NewHandler(adminhttp.Deps{
		Admin:          adminUC,
		Realm:          realmUC,
		Identity:       identityUC,
		Client:         clientUC,
		Audit:          auditUC,
		Key:            keyUC,
		Auth:           authUC,
		Verification:   verificationUC,
		TrustedProxies: cfg.TrustedProxies,
		Logger:         logger,
		ServerInfo: inbound.ServerInfo{
			PublicBaseURL:         cfg.PublicBaseURL,
			PasswordResetDelivery: recoveryNotifier != nil,
		},
		CookieSecure: cfg.CookieSecure,
	})

	mfaCookieKey := sha256.Sum256(append([]byte("identra:auth:mfa-cookie:"), cfg.MasterKey...))
	authHandler, err := authhttp.NewHandler(authhttp.Deps{
		Auth:           authUC,
		Identity:       identityUC,
		Realms:         realmUC,
		Logos:          realmUC,
		FlowStore:      oidcRepo,
		Clients:        clientUC,
		Recovery:       recoveryUC,
		Verification:   verificationUC,
		MFA:            mfaUC,
		MFACookieKey:   mfaCookieKey[:],
		CookieSecure:   cfg.CookieSecure,
		TrustedProxies: cfg.TrustedProxies,
	})
	if err != nil {
		return err
	}

	authMux := http.NewServeMux()
	authHandler.RegisterRoutes(authMux)

	// Realm management API for service accounts (client_credentials tokens).
	managementHandler := managementhttp.NewHandler(managementhttp.Deps{
		Verifier:     serviceAccountVerifier{inboundoidc.NewServiceAccountVerifier(oidcRepo)},
		Signatures:   &httpsec.MessageSignatureVerifier{Keys: clientKeyRepo},
		DPoPVerifier: httpsec.NewDPoPVerifier(clientKeyRepo, secStore, secStore),
		Tx:           txManager,
		Idempotency:  secStore,
		Clients:      clientUC,
		Identity:     identityUC,
		Realms:       realmUC,
		Verification: verificationUC,
		Audit:        auditUC,
		Limiter: ratelimit.NewMultiDimRateLimiter(
			ratelimit.RateLimitRule{MaxAttempts: 1200, Window: time.Minute},
			ratelimit.RateLimitRule{MaxAttempts: 600, Window: time.Minute},
			ratelimit.RateLimitRule{},
		),
		TrustedProxies: cfg.TrustedProxies,
		Logger:         logger,
	})

	tokenEncKey := sha256.Sum256(append([]byte("identra:oidc:token-enc:"), cfg.MasterKey...))
	oidcHandler, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL: cfg.PublicBaseURL,
		AllowInsecure: cfg.Env != config.EnvProduction,
		TokenEncKey:   tokenEncKey,
		TokenEncKeyID: "identra-v1",
		CookieSecure:  cfg.CookieSecure,
		Lookup:        realmRepo,
		Repository:    oidcRepo,
		Tx:            txManager,
		ClientKeys:    clientKeyRepo,
		Replay:        secStore,
		DPoPNonces:    secStore,
		// Generous per-IP budgets: they bound floods of client-authentication and token lookups
		// without throttling a busy confidential client behind one address.
		EndpointLimiter: ratelimit.NewMultiDimRateLimiter(
			ratelimit.RateLimitRule{MaxAttempts: 600, Window: time.Minute},
			ratelimit.RateLimitRule{MaxAttempts: 300, Window: time.Minute},
			ratelimit.RateLimitRule{},
		),
		TrustedProxies: cfg.TrustedProxies,
		Management:     managementHandler,
	})
	if err != nil {
		return err
	}

	realmDispatcher := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authhttp.IsAuthUIPath(r.URL.Path) {
			authMux.ServeHTTP(w, r)
			return
		}
		oidcHandler.ServeHTTP(w, r)
	})

	metrics := telemetry.NewMetrics()
	var metricsSrv *http.Server
	if cfg.MetricsAddr != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", metrics.Handler())
		metricsSrv = httpserver.NewServer(cfg.MetricsAddr, metricsMux)
		go func() {
			logger.Info("identra internal metrics listener starting", "addr", cfg.MetricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("metrics server error", "error", err)
			}
		}()
	}

	var adminHost string
	if cfg.AdminBaseParsedURL != nil {
		adminHost = cfg.AdminBaseParsedURL.Host
	}
	router := inboundhttp.NewRouter(inboundhttp.Dependencies{
		Logger:       logger,
		Metrics:      metrics,
		CookieSecure: cfg.CookieSecure,
		ReadyCheck: func(c context.Context) error {
			return pool.Ping(c)
		},
		OIDCHandler:    realmDispatcher,
		AdminUIHandler: adminweb.Handler(),
		DocsHandler:    docsweb.Handler(),
		RegisterAPI:    adminHandler.RegisterRoutes,
		PublicHost:     cfg.PublicBaseParsedURL.Host,
		AdminHost:      adminHost,
		TrustedProxies: cfg.TrustedProxies,
	})

	srv := httpserver.NewServer(cfg.HTTPAddr, router)
	listen := srv.ListenAndServe
	if cfg.TLSCertificate != nil {
		httpserver.EnableTLS(srv, *cfg.TLSCertificate)
		listen = func() error { return srv.ListenAndServeTLS("", "") }
	} else if cfg.Env == config.EnvProduction {
		logger.Warn("HTTP listener without TLS: keep the reverse proxy to Identra hop on a private, isolated network or set TLS_CERT_FILE and TLS_KEY_FILE")
	}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("identra server starting", "addr", cfg.HTTPAddr, "env", cfg.Env, "tls", cfg.TLSCertificate != nil)
		if err := listen(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if metricsSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = metricsSrv.Shutdown(shutCtx)
			cancel()
		}
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if metricsSrv != nil {
			_ = metricsSrv.Shutdown(shutCtx)
		}
		return srv.Shutdown(shutCtx)
	}
}

// serviceAccountVerifier adapts the OIDC service account verifier to the management API port.
type serviceAccountVerifier struct {
	v *inboundoidc.ServiceAccountVerifier
}

func (a serviceAccountVerifier) Verify(ctx context.Context, raw string) (managementhttp.Token, error) {
	tok, err := a.v.Verify(ctx, raw)
	if err != nil {
		return managementhttp.Token{}, err
	}
	return managementhttp.Token{ClientID: tok.ClientID, Scopes: tok.Scopes, DPoPJKT: tok.DPoPJKT}, nil
}
