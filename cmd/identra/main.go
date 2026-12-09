package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/DiogoBrazil/identra/internal/admin"
	"github.com/DiogoBrazil/identra/internal/audit"
	"github.com/DiogoBrazil/identra/internal/auth"
	"github.com/DiogoBrazil/identra/internal/client"
	"github.com/DiogoBrazil/identra/internal/config"
	"github.com/DiogoBrazil/identra/internal/crypto"
	"github.com/DiogoBrazil/identra/internal/identity"
	"github.com/DiogoBrazil/identra/internal/notify"
	"github.com/DiogoBrazil/identra/internal/oidc"
	"github.com/DiogoBrazil/identra/internal/platform/database"
	"github.com/DiogoBrazil/identra/internal/platform/httpserver"
	"github.com/DiogoBrazil/identra/internal/platform/telemetry"
	"github.com/DiogoBrazil/identra/internal/realm"
	adminweb "github.com/DiogoBrazil/identra/web/admin"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch subcmd {
	case "serve":
		err = runServe()
	case "migrate":
		err = runMigrate()
	case "bootstrap-admin":
		err = runBootstrapAdmin(args)
	case "rotate-master-key":
		err = runRotateMasterKey(args)
	case "healthcheck":
		err = runHealthcheck()
	default:
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "identra %s failed: %v\n", subcmd, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: identra <serve|migrate|bootstrap-admin|rotate-master-key|healthcheck>")
}

func runRotateMasterKey(args []string) error {
	fs := flag.NewFlagSet("rotate-master-key", flag.ContinueOnError)
	oldKeyFile := fs.String("old-key-file", "", "Path to current MASTER_KEY file")
	newKeyFile := fs.String("new-key-file", "", "Path to new MASTER_KEY file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *oldKeyFile == "" || *newKeyFile == "" {
		return errors.New("--old-key-file and --new-key-file are required")
	}

	oldRaw, err := os.ReadFile(*oldKeyFile)
	if err != nil {
		return fmt.Errorf("read old-key-file: %w", err)
	}
	newRaw, err := os.ReadFile(*newKeyFile)
	if err != nil {
		return fmt.Errorf("read new-key-file: %w", err)
	}
	oldKey, err := config.DecodeMasterKey(string(oldRaw))
	if err != nil {
		return fmt.Errorf("invalid old master key: %w", err)
	}
	newKey, err := config.DecodeMasterKey(string(newRaw))
	if err != nil {
		return fmt.Errorf("invalid new master key: %w", err)
	}

	oldCipher, err := crypto.NewEnvelopeCipher(oldKey)
	if err != nil {
		return err
	}
	newCipher, err := crypto.NewEnvelopeCipher(newKey)
	if err != nil {
		return err
	}

	dsn := firstNonEmpty(readEnvOrFile("DATABASE_URL"), readEnvOrFile("MIGRATOR_DATABASE_URL"))
	if dsn == "" {
		return errors.New("DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	pool, err := database.NewPool(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := crypto.RotateMasterKey(ctx, pool, oldCipher, newCipher); err != nil {
		return err
	}
	fmt.Println("master key rotation completed successfully")
	return nil
}

func runMigrate() error {
	dsn := firstNonEmpty(readEnvOrFile("MIGRATOR_DATABASE_URL"), readEnvOrFile("DATABASE_URL"))
	if dsn == "" {
		return errors.New("MIGRATOR_DATABASE_URL or DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := database.Migrate(ctx, dsn); err != nil {
		return err
	}
	fmt.Println("migrations applied successfully")
	return nil
}

func runBootstrapAdmin(args []string) error {
	fs := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	email := fs.String("email", "", "Global administrator email")
	passwordFile := fs.String("password-file", "", "Path to file containing administrator password")
	passwordEnv := fs.String("password-env", "IDENTRA_BOOTSTRAP_PASSWORD", "Environment variable containing administrator password")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*email) == "" {
		return errors.New("--email is required")
	}

	var password string
	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		if err != nil {
			return fmt.Errorf("read --password-file: %w", err)
		}
		password = strings.TrimRight(string(b), "\r\n")
	} else {
		password = os.Getenv(*passwordEnv)
	}
	if password == "" {
		return fmt.Errorf("password must be provided via --password-file or %s", *passwordEnv)
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := database.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	cipher, err := crypto.NewEnvelopeCipher(cfg.MasterKey)
	if err != nil {
		return err
	}
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{}, 0)
	auditSvc := audit.NewService(audit.NewPostgresRepository(pool))
	adminSvc := admin.NewService(admin.NewPostgresRepository(pool, auditSvc), hasher, cipher, auditSvc)

	created, err := adminSvc.BootstrapGlobalAdmin(ctx, *email, password)
	if err != nil {
		return err
	}
	fmt.Printf("global administrator bootstrapped: id=%s email=%s\n", created.ID, created.Email)
	return nil
}

// globalAdminBootstrapper is the part of admin.Service used by the startup seed.
type globalAdminBootstrapper interface {
	BootstrapGlobalAdmin(ctx context.Context, email, password string) (admin.Administrator, error)
}

// ensureBootstrapAdmin creates the first global administrator at startup from ADMIN_EMAIL and
// ADMIN_PASSWORD (or ADMIN_PASSWORD_FILE) when no global administrator exists yet. It is a
// no-op when neither variable is set or when an administrator already exists, and it fails
// closed on partial or invalid configuration so a misconfigured instance does not start.
func ensureBootstrapAdmin(ctx context.Context, svc globalAdminBootstrapper, logger *slog.Logger) error {
	email := strings.TrimSpace(os.Getenv("ADMIN_EMAIL"))
	password, err := readSecretEnv("ADMIN_PASSWORD")
	if err != nil {
		return err
	}
	if email == "" && password == "" {
		return nil
	}
	if email == "" || password == "" {
		return errors.New("startup admin bootstrap requires both ADMIN_EMAIL and ADMIN_PASSWORD (or ADMIN_PASSWORD_FILE)")
	}

	created, err := svc.BootstrapGlobalAdmin(ctx, email, password)
	switch {
	case errors.Is(err, admin.ErrBootstrapAlreadyDone):
		logger.Info("global administrator already exists, skipping startup bootstrap")
		return nil
	case errors.Is(err, admin.ErrWeakPassword):
		return fmt.Errorf("startup admin bootstrap: ADMIN_PASSWORD must have at least %d characters", admin.AdminMinPasswordLength)
	case err != nil:
		return fmt.Errorf("startup admin bootstrap: %w", err)
	}
	logger.Info("global administrator bootstrapped at startup", "admin_id", created.ID.String(), "email", created.Email)
	return nil
}

// readSecretEnv reads KEY_FILE when set (failing if it cannot be read) and otherwise KEY.
func readSecretEnv(key string) (string, error) {
	if p := strings.TrimSpace(os.Getenv(key + "_FILE")); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", key, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return os.Getenv(key), nil
}

func runServe() error {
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

	cipher, err := crypto.NewEnvelopeCipher(cfg.MasterKey)
	if err != nil {
		return err
	}
	hasher := crypto.NewPasswordHasher(crypto.Argon2Params{}, 0)

	auditRepo := audit.NewPostgresRepository(pool)
	auditSvc := audit.NewService(auditRepo)
	realmRepo := realm.NewPostgresRepository(pool, auditSvc)
	realmSvc := realm.NewService(realmRepo, cipher)
	adminRepo := admin.NewPostgresRepository(pool, auditSvc)
	adminSvc := admin.NewService(adminRepo, hasher, cipher, auditSvc)
	if err := ensureBootstrapAdmin(ctx, adminSvc, logger); err != nil {
		return err
	}
	identityRepo := identity.NewPostgresRepository(pool, auditSvc)
	identitySvc := identity.NewService(identityRepo, hasher, cfg.MasterKey)
	clientRepo := client.NewPostgresRepository(pool, auditSvc)
	clientSvc := client.NewService(clientRepo)
	identitySvc.SetPublishGuard(admin.SchemaReferenceGuard(realmSvc, clientSvc))
	adminHandler := admin.NewHandler(adminSvc, realmSvc, identitySvc, clientSvc, auditSvc, cfg.CookieSecure)
	adminHandler.SetKeyStore(crypto.NewPostgresKeyStoreRepository(pool, auditSvc), cipher)

	authRepo := auth.NewPostgresRepository(pool, auditSvc)
	rateLimiter := auth.NewMultiDimRateLimiter(auth.RateLimitRule{}, auth.RateLimitRule{}, auth.RateLimitRule{})
	authSvc := auth.NewService(authRepo, identitySvc, hasher, auditSvc, rateLimiter)
	mfaSvc := auth.NewMFAService(auth.NewPostgresMFARepository(pool, auditSvc), cipher, auditSvc)
	authSvc.SetMFAService(mfaSvc)
	authHandler, err := auth.NewHandler(authSvc, identitySvc, realmSvc, cfg.CookieSecure, cfg.TrustedProxies)
	if err != nil {
		return err
	}
	mfaCookieKey := sha256.Sum256(append([]byte("identra:auth:mfa-cookie:"), cfg.MasterKey...))
	authHandler.SetMFAService(mfaSvc, mfaCookieKey[:])

	tokenEncKey := sha256.Sum256(append([]byte("identra:oidc:token-enc:"), cfg.MasterKey...))
	dispatcher := oidc.NewBackChannelLogoutDispatcher(cfg.Env != config.EnvProduction)
	oidcRepo := oidc.NewPostgresRepository(pool, cipher, clientSvc, auditSvc, dispatcher)
	oidcRepo.SetPublicBaseURL(cfg.PublicBaseURL)
	authSvc.SetLogoutNotifier(oidcRepo)
	authHandler.SetAuthFlowStore(oidcRepo)

	// Password reset by e-mail is available only when SMTP is configured for the instance.
	var recoveryNotifier auth.RecoveryNotifier
	var verificationNotifier auth.VerificationNotifier
	if cfg.SMTP.Enabled() {
		sender, err := notify.NewSMTPSender(notify.SMTPConfig{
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
		notifySvc := notify.NewService(notify.NewPostgresOutboxRepository(pool), cipher, sender)
		recoveryNotifier = notifySvc
		verificationNotifier = notifySvc
		go notifySvc.Run(ctx, 5*time.Second, logger)
		logger.Info("password reset e-mail delivery enabled", "smtp_host", cfg.SMTP.Host, "smtp_tls", cfg.SMTP.TLSMode)
	}
	recoverySvc := auth.NewRecoveryService(
		auth.NewPostgresActionTokenRepository(pool, auditSvc),
		identitySvc, hasher, recoveryNotifier, rateLimiter, cfg.PublicBaseURL,
	)
	recoverySvc.SetLogoutNotifier(oidcRepo)
	authHandler.SetRecoveryService(recoverySvc)

	// E-mail verification: required to sign in whenever the realm has an e-mail attribute.
	verificationSvc := auth.NewVerificationService(
		auth.NewPostgresVerificationTokenRepository(pool, auditSvc),
		identitySvc, hasher, verificationNotifier, rateLimiter, cfg.PublicBaseURL,
	)
	authSvc.SetVerificationService(verificationSvc)
	authHandler.SetVerificationService(verificationSvc)
	adminHandler.SetVerificationService(verificationSvc)
	adminHandler.SetAuthService(authSvc)
	adminHandler.SetServerInfo(admin.ServerInfo{
		PublicBaseURL:         cfg.PublicBaseURL,
		PasswordResetDelivery: recoveryNotifier != nil,
	})

	authMux := http.NewServeMux()
	authHandler.RegisterRoutes(authMux)

	oidcHandler, err := oidc.NewMultiRealmHandler(oidc.ProviderConfig{
		PublicBaseURL: cfg.PublicBaseURL,
		AllowInsecure: cfg.Env != config.EnvProduction,
		TokenEncKey:   tokenEncKey,
		TokenEncKeyID: "identra-v1",
		CookieSecure:  cfg.CookieSecure,
		Lookup:        &realmLookupAdapter{svc: realmSvc},
		Repository:    oidcRepo,
	})
	if err != nil {
		return err
	}

	realmDispatcher := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.IsAuthUIPath(r.URL.Path) {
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
	router := httpserver.NewRouter(httpserver.Dependencies{
		Logger:       logger,
		Metrics:      metrics,
		CookieSecure: cfg.CookieSecure,
		ReadyCheck: func(c context.Context) error {
			return pool.Ping(c)
		},
		OIDCHandler:    realmDispatcher,
		AdminUIHandler: adminweb.Handler(),
		RegisterAPI:    adminHandler.RegisterRoutes,
		PublicHost:     cfg.PublicBaseParsedURL.Host,
		AdminHost:      adminHost,
	})

	srv := httpserver.NewServer(cfg.HTTPAddr, router)
	errCh := make(chan error, 1)
	go func() {
		logger.Info("identra server starting", "addr", cfg.HTTPAddr, "env", cfg.Env)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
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

func runHealthcheck() error {
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected healthz status %d", resp.StatusCode)
	}
	return nil
}

type realmLookupAdapter struct {
	svc *realm.Service
}

func (a *realmLookupAdapter) GetActiveBySlug(ctx context.Context, slug string) (oidc.RealmInfo, error) {
	r, err := a.svc.GetBySlug(ctx, slug)
	if err != nil {
		return oidc.RealmInfo{}, err
	}
	if r.Status != realm.StatusActive {
		return oidc.RealmInfo{}, oidc.ErrRealmDisabled
	}
	return oidc.RealmInfo{ID: r.ID, Slug: r.Slug}, nil
}

func readEnvOrFile(key string) string {
	if p := strings.TrimSpace(os.Getenv(key + "_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return strings.TrimSpace(os.Getenv(key))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
