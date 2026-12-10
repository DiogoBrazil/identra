package bootstrap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	cryptoadapter "github.com/DiogoBrazil/identra/internal/adapters/outbound/crypto"
	"github.com/DiogoBrazil/identra/internal/adapters/outbound/postgres"
	adminusecase "github.com/DiogoBrazil/identra/internal/application/usecase/admin"
	auditusecase "github.com/DiogoBrazil/identra/internal/application/usecase/audit"
	keyusecase "github.com/DiogoBrazil/identra/internal/application/usecase/key"
	adminentity "github.com/DiogoBrazil/identra/internal/domain/entities/admin"
	"github.com/DiogoBrazil/identra/internal/infrastructure/config"
	"github.com/DiogoBrazil/identra/internal/infrastructure/database"
)

// RunMigrate applies embedded Goose PostgreSQL migrations using an advisory lock.
func RunMigrate() error {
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

// RunBootstrapAdmin creates the initial global administrator from CLI flags/env.
func RunBootstrapAdmin(args []string) error {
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

	txManager := postgres.NewTxManager(pool)
	cipher, err := cryptoadapter.NewEnvelopeCipher(cfg.MasterKey)
	if err != nil {
		return err
	}
	hasher := cryptoadapter.NewPasswordHasher(cryptoadapter.Argon2Params{}, 0)
	totpProvider := cryptoadapter.NewOTPProvider()
	auditUC := auditusecase.NewService(postgres.NewAuditRepository(pool))
	adminUC := adminusecase.NewService(postgres.NewAdminRepository(pool), hasher, cipher, totpProvider, txManager, auditUC, nil)

	created, err := adminUC.BootstrapGlobalAdmin(ctx, *email, password)
	if err != nil {
		return err
	}
	fmt.Printf("global administrator bootstrapped: id=%s email=%s\n", created.ID, created.Email)
	return nil
}

// RunRotateMasterKey re-encrypts all envelope-encrypted secrets under a new Master Key.
func RunRotateMasterKey(args []string) error {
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

	oldCipher, err := cryptoadapter.NewEnvelopeCipher(oldKey)
	if err != nil {
		return err
	}
	newCipher, err := cryptoadapter.NewEnvelopeCipher(newKey)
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

	keyRepo := postgres.NewKeyStoreRepository(pool)
	keyUC := keyusecase.NewService(keyRepo, keyRepo, nil, postgres.NewTxManager(pool), nil)
	if err := keyUC.RotateMasterKey(ctx, oldCipher, newCipher); err != nil {
		return err
	}
	fmt.Println("master key rotation completed successfully")
	return nil
}

// RunHealthcheck probes the local /healthz endpoint.
func RunHealthcheck() error {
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

// GlobalAdminBootstrapper is the minimal subset of AdminUseCase used by startup seeding.
type GlobalAdminBootstrapper interface {
	BootstrapGlobalAdmin(ctx context.Context, email, password string) (adminentity.Administrator, error)
}

// EnsureBootstrapAdmin creates the first global administrator at startup from ADMIN_EMAIL and
// ADMIN_PASSWORD (or ADMIN_PASSWORD_FILE) when no global administrator exists yet.
func EnsureBootstrapAdmin(ctx context.Context, svc GlobalAdminBootstrapper, logger *slog.Logger) error {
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
	case errors.Is(err, adminentity.ErrBootstrapAlreadyDone):
		logger.Info("global administrator already exists, skipping startup bootstrap")
		return nil
	case errors.Is(err, adminentity.ErrWeakPassword):
		return fmt.Errorf("startup admin bootstrap: ADMIN_PASSWORD must have at least %d characters", adminentity.MinPasswordLength)
	case err != nil:
		return fmt.Errorf("startup admin bootstrap: %w", err)
	}
	logger.Info("global administrator bootstrapped at startup", "admin_id", created.ID.String(), "email", created.Email)
	return nil
}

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
