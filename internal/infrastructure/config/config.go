package config

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Environment names recognized by Identra.
const (
	EnvDevelopment = "development"
	EnvTest        = "test"
	EnvProduction  = "production"
)

// devMasterKey is the development MASTER_KEY published in compose.yml / .env.example
// ("0123456789abcdef0123456789abcdef"). It is rejected in production.
var devMasterKey = []byte("0123456789abcdef0123456789abcdef")

// Config holds the runtime configuration for Identra.
type Config struct {
	Env                      string
	HTTPAddr                 string
	MetricsAddr              string
	PublicBaseURL            string
	PublicBaseParsedURL      *url.URL
	AdminBaseURL             string
	AdminBaseParsedURL       *url.URL
	DatabaseURL              string
	MigratorDatabaseURL      string
	MasterKey                []byte
	CookieSecure             bool
	TrustedProxies           []netip.Prefix
	AllowUnproxiedProduction bool
	RateLimit                RateLimitConfig
	LogFormat                string
	LogLevel                 string
	SMTP                     SMTPConfig
	// TLSCertificate, when set from TLS_CERT_FILE and TLS_KEY_FILE, makes the HTTP listener serve
	// TLS so the reverse proxy reaches Identra over HTTPS with certificate verification.
	TLSCertificate *tls.Certificate
	TLSCertFile    string
}

// SMTPConfig configures outbound e-mail (password reset). Delivery is disabled when Host is empty.
type SMTPConfig struct {
	Host             string
	Port             string
	Username         string
	Password         string
	From             string
	TLSMode          string // starttls (default) | tls | none
	AllowPrivateHost bool
}

// Enabled reports whether SMTP delivery is configured.
func (s SMTPConfig) Enabled() bool { return s.Host != "" }

// LoadFromEnv loads configuration from environment variables and *_FILE secret paths,
// applying safe defaults and fail-fast validation.
func LoadFromEnv() (*Config, error) {
	return Load(os.LookupEnv, os.ReadFile)
}

// Load allows deterministic testing of configuration loading and secret file reading.
func Load(lookupEnv func(string) (string, bool), readFile func(string) ([]byte, error)) (*Config, error) {
	getEnvOrFile := func(key string) (string, error) {
		if filePath, ok := lookupEnv(key + "_FILE"); ok && strings.TrimSpace(filePath) != "" {
			data, err := readFile(strings.TrimSpace(filePath))
			if err != nil {
				return "", fmt.Errorf("read %s_FILE: %w", key, err)
			}
			return strings.TrimSpace(string(data)), nil
		}
		val, _ := lookupEnv(key)
		return strings.TrimSpace(val), nil
	}

	envName, ok := lookupEnv("ENV")
	if !ok || strings.TrimSpace(envName) == "" {
		envName = EnvDevelopment
	} else {
		envName = strings.ToLower(strings.TrimSpace(envName))
	}

	httpAddr, _ := lookupEnv("HTTP_ADDR")
	httpAddr = strings.TrimSpace(httpAddr)
	if httpAddr == "" {
		httpAddr = ":8080"
	}

	metricsAddr, _ := lookupEnv("METRICS_ADDR")
	metricsAddr = strings.TrimSpace(metricsAddr)

	publicBaseURL, _ := lookupEnv("PUBLIC_BASE_URL")
	publicBaseURL = strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	adminBaseURL, _ := lookupEnv("ADMIN_BASE_URL")
	adminBaseURL = strings.TrimRight(strings.TrimSpace(adminBaseURL), "/")

	dbURL, err := getEnvOrFile("DATABASE_URL")
	if err != nil {
		return nil, err
	}
	migratorURL, err := getEnvOrFile("MIGRATOR_DATABASE_URL")
	if err != nil {
		return nil, err
	}
	masterKeyRaw, err := getEnvOrFile("MASTER_KEY")
	if err != nil {
		return nil, err
	}

	cookieSecure := envName == EnvProduction
	if rawCookieSecure, ok := lookupEnv("COOKIE_SECURE"); ok && strings.TrimSpace(rawCookieSecure) != "" {
		parsed, err := strconv.ParseBool(strings.TrimSpace(rawCookieSecure))
		if err != nil {
			return nil, fmt.Errorf("invalid COOKIE_SECURE value %q: %w", rawCookieSecure, err)
		}
		cookieSecure = parsed
	}

	rawProxies, _ := lookupEnv("TRUSTED_PROXIES")
	trustedProxies, err := parseTrustedProxies(rawProxies)
	if err != nil {
		return nil, err
	}

	var allowUnproxiedProd bool
	if raw, ok := lookupEnv("ALLOW_UNPROXIED_PRODUCTION"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid ALLOW_UNPROXIED_PRODUCTION value %q: %w", raw, err)
		}
		allowUnproxiedProd = parsed
	}

	rateLimitCfg, err := loadRateLimitConfig(lookupEnv)
	if err != nil {
		return nil, err
	}

	logFormat, _ := lookupEnv("LOG_FORMAT")
	logFormat = strings.ToLower(strings.TrimSpace(logFormat))
	if logFormat == "" {
		if envName == EnvProduction {
			logFormat = "json"
		} else {
			logFormat = "text"
		}
	}

	logLevel, _ := lookupEnv("LOG_LEVEL")
	logLevel = strings.ToLower(strings.TrimSpace(logLevel))
	if logLevel == "" {
		logLevel = "info"
	}

	smtpPassword, err := getEnvOrFile("SMTP_PASSWORD")
	if err != nil {
		return nil, err
	}
	envTrim := func(key string) string {
		v, _ := lookupEnv(key)
		return strings.TrimSpace(v)
	}
	smtpCfg := SMTPConfig{
		Host:     envTrim("SMTP_HOST"),
		Port:     envTrim("SMTP_PORT"),
		Username: envTrim("SMTP_USERNAME"),
		Password: smtpPassword,
		From:     envTrim("SMTP_FROM"),
		TLSMode:  strings.ToLower(envTrim("SMTP_TLS")),
	}
	if smtpCfg.Port == "" {
		smtpCfg.Port = "587"
	}
	if smtpCfg.TLSMode == "" {
		smtpCfg.TLSMode = "starttls"
	}
	if raw := envTrim("SMTP_ALLOW_PRIVATE_HOST"); raw != "" {
		smtpCfg.AllowPrivateHost, err = strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid SMTP_ALLOW_PRIVATE_HOST value %q: %w", raw, err)
		}
	}

	tlsCertFile, tlsKeyFile := envTrim("TLS_CERT_FILE"), envTrim("TLS_KEY_FILE")
	var tlsCert *tls.Certificate
	if tlsCertFile != "" || tlsKeyFile != "" {
		tlsCert, err = loadTLSCertificate(readFile, tlsCertFile, tlsKeyFile)
		if err != nil {
			return nil, err
		}
	}

	var masterKey []byte
	if masterKeyRaw != "" {
		masterKey, err = DecodeMasterKey(masterKeyRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid MASTER_KEY: %w", err)
		}
	}

	cfg := &Config{
		Env:                      envName,
		HTTPAddr:                 httpAddr,
		MetricsAddr:              metricsAddr,
		PublicBaseURL:            publicBaseURL,
		AdminBaseURL:             adminBaseURL,
		DatabaseURL:              dbURL,
		MigratorDatabaseURL:      migratorURL,
		MasterKey:                masterKey,
		CookieSecure:             cookieSecure,
		TrustedProxies:           trustedProxies,
		AllowUnproxiedProduction: allowUnproxiedProd,
		RateLimit:                rateLimitCfg,
		LogFormat:                logFormat,
		LogLevel:                 logLevel,
		SMTP:                     smtpCfg,
		TLSCertificate:           tlsCert,
		TLSCertFile:              tlsCertFile,
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate enforces fail-fast invariants on loaded configuration.
func (c *Config) Validate() error {
	switch c.Env {
	case EnvDevelopment, EnvTest, EnvProduction:
	default:
		return fmt.Errorf("invalid ENV %q: must be development, test, or production", c.Env)
	}

	if c.PublicBaseURL == "" {
		return errors.New("PUBLIC_BASE_URL is required")
	}
	parsedURL, err := url.Parse(c.PublicBaseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" || parsedURL.User != nil {
		return fmt.Errorf("invalid PUBLIC_BASE_URL %q", c.PublicBaseURL)
	}
	if parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return errors.New("PUBLIC_BASE_URL must not contain query parameters or fragments")
	}
	c.PublicBaseParsedURL = parsedURL
	if c.AdminBaseURL != "" {
		adminURL, err := url.Parse(c.AdminBaseURL)
		if err != nil || (adminURL.Scheme != "http" && adminURL.Scheme != "https") || adminURL.Hostname() == "" || adminURL.User != nil ||
			adminURL.Path != "" || adminURL.RawQuery != "" || adminURL.ForceQuery || adminURL.Fragment != "" {
			return errors.New("ADMIN_BASE_URL must be an HTTP origin")
		}
		if strings.EqualFold(strings.TrimSuffix(adminURL.Hostname(), "."), strings.TrimSuffix(parsedURL.Hostname(), ".")) {
			return errors.New("ADMIN_BASE_URL must use a hostname distinct from PUBLIC_BASE_URL")
		}
		c.AdminBaseParsedURL = adminURL
	}

	if c.DatabaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}

	if len(c.MasterKey) < 32 {
		return fmt.Errorf("MASTER_KEY must decode to at least 32 bytes (got %d)", len(c.MasterKey))
	}

	switch c.LogFormat {
	case "text", "json":
	default:
		return fmt.Errorf("invalid LOG_FORMAT %q: must be text or json", c.LogFormat)
	}

	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid LOG_LEVEL %q: must be debug, info, warn, or error", c.LogLevel)
	}

	if c.SMTP.Enabled() {
		if c.SMTP.From == "" {
			return errors.New("SMTP_FROM is required when SMTP_HOST is set")
		}
		switch c.SMTP.TLSMode {
		case "starttls", "tls", "none":
		default:
			return fmt.Errorf("invalid SMTP_TLS %q: must be starttls, tls, or none", c.SMTP.TLSMode)
		}
		if c.SMTP.Port != "" {
			if p, err := strconv.Atoi(c.SMTP.Port); err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid SMTP_PORT %q", c.SMTP.Port)
			}
		}
	}

	switch c.RateLimit.SharedStore {
	case "postgres", "memory":
	default:
		return fmt.Errorf("invalid RATE_LIMIT_SHARED_STORE %q: must be postgres or memory", c.RateLimit.SharedStore)
	}

	if c.Env == EnvProduction {
		// The development MASTER_KEY is published in the repository (compose.yml / .env.example);
		// reusing it in production would make every envelope-encrypted secret (realm signing keys,
		// TOTP secrets) decryptable by anyone who read the source. Refuse it (constant-time).
		if subtle.ConstantTimeCompare(c.MasterKey, devMasterKey) == 1 {
			return errors.New("refusing the published development MASTER_KEY in production: generate a fresh 32-byte key")
		}
		if c.SMTP.Enabled() && (c.SMTP.TLSMode == "none" || c.SMTP.AllowPrivateHost) {
			return errors.New("SMTP_TLS=none and SMTP_ALLOW_PRIVATE_HOST are not allowed in production")
		}
		if parsedURL.Scheme != "https" {
			return errors.New("PUBLIC_BASE_URL must use https:// in production")
		}
		if !c.CookieSecure {
			return errors.New("COOKIE_SECURE must be true in production")
		}
		if c.AdminBaseParsedURL == nil || c.AdminBaseParsedURL.Scheme != "https" {
			return errors.New("ADMIN_BASE_URL must be an HTTPS origin in production")
		}
		if !c.RateLimit.Enabled {
			return errors.New("RATE_LIMIT_ENABLED must be true in production")
		}
		if len(c.TrustedProxies) == 0 && !c.AllowUnproxiedProduction {
			return errors.New("TRUSTED_PROXIES is required in production (or set ALLOW_UNPROXIED_PRODUCTION=true for direct deployments)")
		}
	}

	return nil
}

// loadTLSCertificate reads and validates the listener certificate chain and private key.
func loadTLSCertificate(readFile func(string) ([]byte, error), certFile, keyFile string) (*tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	certPEM, err := readFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read TLS_CERT_FILE: %w", err)
	}
	keyPEM, err := readFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read TLS_KEY_FILE: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS certificate or key: %w", err)
	}
	if cert.Leaf == nil || time.Now().After(cert.Leaf.NotAfter) {
		return nil, errors.New("TLS certificate is expired")
	}
	return &cert, nil
}

// DecodeMasterKey parses a >= 32-byte Master Key from base64 or hex encoding.
func DecodeMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	return nil, errors.New("must be base64 or hex encoding at least 32 bytes")
}

func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			prefix, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("invalid TRUSTED_PROXIES CIDR %q: %w", p, err)
			}
			prefixes = append(prefixes, prefix.Masked())
		} else {
			addr, err := netip.ParseAddr(p)
			if err != nil {
				return nil, fmt.Errorf("invalid TRUSTED_PROXIES IP %q: %w", p, err)
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes, nil
}
