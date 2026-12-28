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
	"strings"
	"syscall"
	"time"

	"golang.org/x/time/rate"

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
	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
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
	metrics := telemetry.NewMetrics()
	rlObserver := metricsRateLimitObserver{metrics: metrics}
	rlCatalog, err := buildRateLimitCatalog(cfg.RateLimit)
	if err != nil {
		return fmt.Errorf("configure rate limit catalog: %w", err)
	}
	rlHasher := ratelimit.NewKeyHasher(cfg.MasterKey)
	memLimiter, err := ratelimit.NewMemoryLimiter(ratelimit.MemoryOptions{
		Catalog:    rlCatalog,
		Hasher:     rlHasher,
		MaxBuckets: cfg.RateLimit.MemoryMaxBuckets,
		Observer:   rlObserver,
	})
	if err != nil {
		return fmt.Errorf("configure memory rate limiter: %w", err)
	}
	var pgLimiter *ratelimit.PostgresLimiter
	if cfg.RateLimit.SharedStore == "postgres" {
		pgLimiter, err = ratelimit.NewPostgresLimiter(ratelimit.PostgresOptions{
			Pool:     pool,
			Catalog:  rlCatalog,
			Hasher:   rlHasher,
			Timeout:  cfg.RateLimit.PostgresTimeout,
			Observer: rlObserver,
		})
		if err != nil {
			return fmt.Errorf("configure postgres rate limiter: %w", err)
		}
	}
	rateLimiter, err := ratelimit.NewHybridLimiter(ratelimit.HybridOptions{
		Enabled:  cfg.RateLimit.Enabled,
		Catalog:  rlCatalog,
		Memory:   memLimiter,
		Postgres: pgLimiter,
		Observer: rlObserver,
		Logger:   logger,
	})
	if err != nil {
		return fmt.Errorf("configure hybrid rate limiter: %w", err)
	}
	rateLimiter.StartJanitor(ctx, 15*time.Second)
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
	emailChangeRepo := postgres.NewEmailChangeRepository(pool)

	// Core application use cases
	auditUC := auditusecase.NewService(auditRepo)
	realmUC := realmusecase.NewService(realmRepo, keyGen, txManager, auditUC, identityRepo,
		realmusecase.WithLogoSanitizer(imaging.NewLogoSanitizer()))
	adminUC := adminusecase.NewService(adminRepo, hasher, cipher, totpProvider, txManager, auditUC, rateLimiter)
	if err := EnsureBootstrapAdmin(ctx, adminUC, logger); err != nil {
		return err
	}
	clientUC := clientusecase.NewService(clientRepo, clientKeyRepo, clientKeyValidator, txManager, auditUC, identityRepo, clientusecase.WithRealmLookup(realmRepo), clientusecase.WithCallbackPolicy(func(raw string) error {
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
		identityusecase.WithAvatarSanitizer(imaging.NewAvatarSanitizer()),
		identityusecase.WithAvatarRepository(identityRepo),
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
	var emailChangeNotifier inbound.EmailChangeNotifier
	var mfaOptions []authusecase.MFAOption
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
		emailChangeNotifier = notifyUC
		mfaOptions = append(mfaOptions, authusecase.WithMFANotices(notifyUC, identityUC))
		go notifyUC.Run(ctx, 5*time.Second, logger)
		logger.Info("password reset e-mail delivery enabled", "smtp_host", cfg.SMTP.Host, "smtp_tls", cfg.SMTP.TLSMode)
	}
	// Retention janitor: removes expired grants, sessions, action tokens and finished e-mail jobs.
	go maintenanceusecase.NewService(postgres.NewMaintenanceRepository(pool)).Run(ctx, 15*time.Minute, logger)

	// Auth, MFA, Recovery, and Verification use cases (all explicit constructor DI)
	mfaUC := authusecase.NewMFAService(mfaRepo, cipher, totpProvider, txManager, auditUC, rateLimiter, oidcRepo, mfaOptions...)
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
	emailChangeUC := authusecase.NewEmailChangeService(authusecase.EmailChangeDeps{
		Repo:        emailChangeRepo,
		Identity:    identityUC,
		Auth:        authUC,
		IndexHasher: indexHasher,
		Notifier:    emailChangeNotifier,
		RateLimiter: rateLimiter,
		Logout:      oidcRepo,
		Tx:          txManager,
		Audit:       auditUC,
		PublicBase:  cfg.PublicBaseURL,
	})

	// Inbound HTTP handlers (all explicit constructor DI, zero setters)
	adminHandler := adminhttp.NewHandler(adminhttp.Deps{
		Admin:          adminUC,
		Realm:          realmUC,
		Identity:       identityUC,
		UserAvatars:    identityUC,
		Client:         clientUC,
		Audit:          auditUC,
		Key:            keyUC,
		Auth:           authUC,
		Verification:   verificationUC,
		RateLimiter:    rateLimiter,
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
		UserAvatars:    identityUC,
		Realms:         realmUC,
		Logos:          realmUC,
		FlowStore:      oidcRepo,
		Clients:        clientUC,
		Recovery:       recoveryUC,
		Verification:   verificationUC,
		EmailChange:    emailChangeUC,
		MFA:            mfaUC,
		RateLimiter:    rateLimiter,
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
		Verifier:       serviceAccountVerifier{inboundoidc.NewServiceAccountVerifier(oidcRepo)},
		Signatures:     &httpsec.MessageSignatureVerifier{Keys: clientKeyRepo},
		DPoPVerifier:   httpsec.NewDPoPVerifier(clientKeyRepo, secStore, secStore),
		Tx:             txManager,
		Idempotency:    secStore,
		Clients:        clientUC,
		Identity:       identityUC,
		UserAvatars:    identityUC,
		Realms:         realmUC,
		Verification:   verificationUC,
		Recovery:       recoveryUC,
		Sessions:       authUC,
		Audit:          auditUC,
		Limiter:        rateLimiter,
		TrustedProxies: cfg.TrustedProxies,
		Logger:         logger,
	})

	tokenEncKey := sha256.Sum256(append([]byte("identra:oidc:token-enc:"), cfg.MasterKey...))
	oidcHandler, err := inboundoidc.NewMultiRealmHandler(inboundoidc.ProviderConfig{
		PublicBaseURL:   cfg.PublicBaseURL,
		AllowInsecure:   cfg.Env != config.EnvProduction,
		TokenEncKey:     tokenEncKey,
		TokenEncKeyID:   "identra-v1",
		CookieSecure:    cfg.CookieSecure,
		Lookup:          realmRepo,
		Repository:      oidcRepo,
		Tx:              txManager,
		ClientKeys:      clientKeyRepo,
		Replay:          secStore,
		DPoPNonces:      secStore,
		EndpointLimiter: rateLimiter,
		TrustedProxies:  cfg.TrustedProxies,
		Management:      managementHandler,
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
		OIDCHandler:       realmDispatcher,
		AdminUIHandler:    adminweb.Handler(),
		DocsHandler:       docsweb.Handler(),
		RegisterAPI:       adminHandler.RegisterRoutes,
		PublicHost:        cfg.PublicBaseParsedURL.Host,
		AdminHost:         adminHost,
		TrustedProxies:    cfg.TrustedProxies,
		PublicRateLimiter: rateLimiter,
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

// metricsRateLimitObserver bridges ratelimit.Observer to telemetry.Metrics.
type metricsRateLimitObserver struct {
	metrics *telemetry.Metrics
}

func (o metricsRateLimitObserver) ObserveDecision(policy outbound.RateLimitPolicy, allowed bool, dimension, store string, dur time.Duration) {
	o.metrics.ObserveRateLimitDecision(string(policy), allowed, dimension, store, dur)
}

func (o metricsRateLimitObserver) ObserveActiveBuckets(store string, count int64) {
	o.metrics.ObserveRateLimitActiveBuckets(store, count)
}

func (o metricsRateLimitObserver) ObserveEvictions(reason ratelimit.EvictionReason, count int64) {
	o.metrics.ObserveRateLimitEvictions(string(reason), count)
}

func (o metricsRateLimitObserver) ObserveStoreError(store, action string) {
	o.metrics.ObserveRateLimitStoreError(store, action)
}

func buildRateLimitCatalog(cfg config.RateLimitConfig) (ratelimit.Catalog, error) {
	cat := ratelimit.DefaultCatalog()
	for key, ov := range cfg.Overrides {
		parts := strings.SplitN(key, ":", 2)
		if len(parts) != 2 {
			continue
		}
		pol := outbound.RateLimitPolicy(parts[0])
		dim := parts[1]
		spec, ok := cat.Policies[pol]
		if !ok {
			return ratelimit.Catalog{}, fmt.Errorf("unknown rate limit policy %q", pol)
		}
		rule, ok := spec.Rules[dim]
		if !ok {
			return ratelimit.Catalog{}, fmt.Errorf("unknown dimension %q for policy %q", dim, pol)
		}
		if ov.RatePerSec != nil {
			rule.Rate = rate.Limit(*ov.RatePerSec)
		}
		if ov.Burst != nil {
			rule.Burst = *ov.Burst
		}
		spec.Rules[dim] = rule
		cat.Policies[pol] = spec
	}
	if err := cat.Validate(); err != nil {
		return ratelimit.Catalog{}, err
	}
	return cat, nil
}
