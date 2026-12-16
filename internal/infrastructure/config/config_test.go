package config

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func validBase64Key() string {
	// A non-development 32-byte key: the published dev key is rejected in production.
	return base64.StdEncoding.EncodeToString([]byte("ABCDEF0123456789ABCDEF0123456789"))
}

func devBase64Key() string {
	return base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func mapEnv(values map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := values[k]
		return v, ok
	}
}

func noFiles(string) ([]byte, error) {
	return nil, errors.New("unexpected file read")
}

func TestLoadProductionFailFast(t *testing.T) {
	base := map[string]string{
		"ENV":             "production",
		"PUBLIC_BASE_URL": "https://sso.example.com",
		"ADMIN_BASE_URL":  "https://admin.example.com",
		"DATABASE_URL":    "postgres://identra_app:pw@db:5432/identra",
		"MASTER_KEY":      validBase64Key(),
		"COOKIE_SECURE":   "true",
		"TRUSTED_PROXIES": "10.0.0.0/8, 127.0.0.1",
	}

	cfg, err := Load(mapEnv(base), noFiles)
	if err != nil {
		t.Fatalf("expected valid production config, got error: %v", err)
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("expected 2 trusted proxies, got %d", len(cfg.TrustedProxies))
	}
	if cfg.LogFormat != "json" {
		t.Fatalf("expected json log format in production, got %q", cfg.LogFormat)
	}

	t.Run("rejects http in production", func(t *testing.T) {
		env := cloneMap(base)
		env["PUBLIC_BASE_URL"] = "http://sso.example.com"
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("expected error for http PUBLIC_BASE_URL in production")
		}
	})

	t.Run("rejects insecure cookie in production", func(t *testing.T) {
		env := cloneMap(base)
		env["COOKIE_SECURE"] = "false"
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("expected error for COOKIE_SECURE=false in production")
		}
	})

	for _, invalidOrigin := range []string{"", "http://admin.example.com", "https://sso.example.com:9443", "https://admin.example.com/path"} {
		t.Run("invalid admin origin "+invalidOrigin, func(t *testing.T) {
			env := cloneMap(base)
			env["ADMIN_BASE_URL"] = invalidOrigin
			if _, err := Load(mapEnv(env), noFiles); err == nil {
				t.Fatal("production accepted an invalid administrative origin")
			}
		})
	}

	t.Run("rejects published development master key in production", func(t *testing.T) {
		env := cloneMap(base)
		env["MASTER_KEY"] = devBase64Key()
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("production accepted the published development MASTER_KEY")
		}
	})

	t.Run("rejects short master key", func(t *testing.T) {
		env := cloneMap(base)
		env["MASTER_KEY"] = base64.StdEncoding.EncodeToString([]byte("too-short"))
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("expected error for short MASTER_KEY")
		}
	})

	t.Run("rejects invalid CIDR", func(t *testing.T) {
		env := cloneMap(base)
		env["TRUSTED_PROXIES"] = "not-a-cidr"
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("expected error for invalid TRUSTED_PROXIES")
		}
	})

	t.Run("rejects empty TRUSTED_PROXIES in production without explicit opt-in", func(t *testing.T) {
		env := cloneMap(base)
		delete(env, "TRUSTED_PROXIES")
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("expected error when TRUSTED_PROXIES is empty in production")
		}
		env["ALLOW_UNPROXIED_PRODUCTION"] = "true"
		if _, err := Load(mapEnv(env), noFiles); err != nil {
			t.Fatalf("expected ALLOW_UNPROXIED_PRODUCTION=true to succeed, got %v", err)
		}
	})

	t.Run("rejects RATE_LIMIT_ENABLED=false in production", func(t *testing.T) {
		env := cloneMap(base)
		env["RATE_LIMIT_ENABLED"] = "false"
		if _, err := Load(mapEnv(env), noFiles); err == nil {
			t.Fatal("expected error for RATE_LIMIT_ENABLED=false in production")
		}
	})

	t.Run("parses rate limit policy overrides", func(t *testing.T) {
		env := cloneMap(base)
		env["RATE_LIMIT_POLICY_OIDC_TOKEN_CLIENT_RATE"] = "1200/1m"
		env["RATE_LIMIT_POLICY_OIDC_TOKEN_CLIENT_BURST"] = "150"
		cfg, err := Load(mapEnv(env), noFiles)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		ov, ok := cfg.RateLimit.Overrides["oidc.token:client"]
		if !ok || ov.RatePerSec == nil || *ov.RatePerSec != 20 || ov.Burst == nil || *ov.Burst != 150 {
			t.Fatalf("unexpected override: %+v", ov)
		}
	})
}

func TestLoadFromSecretFiles(t *testing.T) {
	env := map[string]string{
		"ENV":               "production",
		"PUBLIC_BASE_URL":   "https://sso.example.com/",
		"ADMIN_BASE_URL":    "https://admin.example.com",
		"TRUSTED_PROXIES":   "10.0.0.1/32",
		"DATABASE_URL_FILE": "/run/secrets/db_url",
		"MASTER_KEY_FILE":   "/run/secrets/master_key",
	}
	readFile := func(path string) ([]byte, error) {
		switch path {
		case "/run/secrets/db_url":
			return []byte("postgres://identra_app:pw@db:5432/identra\n"), nil
		case "/run/secrets/master_key":
			return []byte(validBase64Key() + "\n"), nil
		default:
			return nil, errors.New("file not found")
		}
	}

	cfg, err := Load(mapEnv(env), readFile)
	if err != nil {
		t.Fatalf("expected secret file load to succeed, got: %v", err)
	}
	if cfg.PublicBaseURL != "https://sso.example.com" {
		t.Fatalf("expected trailing slash trimmed, got %q", cfg.PublicBaseURL)
	}
	if !strings.Contains(cfg.DatabaseURL, "identra_app") {
		t.Fatalf("unexpected DatabaseURL: %q", cfg.DatabaseURL)
	}
	if len(cfg.MasterKey) != 32 {
		t.Fatalf("expected 32-byte master key, got %d", len(cfg.MasterKey))
	}
}

func cloneMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func TestLoadSMTPConfig(t *testing.T) {
	base := map[string]string{
		"ENV":             "production",
		"PUBLIC_BASE_URL": "https://sso.example.com",
		"ADMIN_BASE_URL":  "https://admin.example.com",
		"TRUSTED_PROXIES": "10.0.0.1/32",
		"DATABASE_URL":    "postgres://identra_app:pw@db:5432/identra",
		"MASTER_KEY":      validBase64Key(),
		"COOKIE_SECURE":   "true",
	}

	cfg, err := Load(mapEnv(base), noFiles)
	if err != nil || cfg.SMTP.Enabled() {
		t.Fatalf("SMTP must stay disabled without SMTP_HOST: enabled=%v err=%v", cfg != nil && cfg.SMTP.Enabled(), err)
	}

	env := cloneMap(base)
	env["SMTP_HOST"] = "smtp.example.com"
	env["SMTP_FROM"] = "Identra <no-reply@example.com>"
	env["SMTP_PASSWORD_FILE"] = "/run/secrets/smtp"
	cfg, err = Load(mapEnv(env), func(path string) ([]byte, error) {
		if path != "/run/secrets/smtp" {
			return nil, errors.New("unexpected file")
		}
		return []byte("s3cret\n"), nil
	})
	if err != nil {
		t.Fatalf("expected valid SMTP config, got %v", err)
	}
	if cfg.SMTP.Port != "587" || cfg.SMTP.TLSMode != "starttls" || cfg.SMTP.Password != "s3cret" {
		t.Fatalf("unexpected SMTP defaults: %+v", cfg.SMTP)
	}

	for name, mutate := range map[string]func(map[string]string){
		"missing from":         func(e map[string]string) { delete(e, "SMTP_FROM") },
		"plaintext in prod":    func(e map[string]string) { e["SMTP_TLS"] = "none" },
		"private host in prod": func(e map[string]string) { e["SMTP_ALLOW_PRIVATE_HOST"] = "true" },
		"invalid tls mode":     func(e map[string]string) { e["SMTP_TLS"] = "ssl" },
		"invalid port":         func(e map[string]string) { e["SMTP_PORT"] = "70000" },
	} {
		t.Run(name, func(t *testing.T) {
			e := cloneMap(env)
			delete(e, "SMTP_PASSWORD_FILE")
			mutate(e)
			if _, err := Load(mapEnv(e), noFiles); err == nil {
				t.Fatal("expected SMTP configuration error")
			}
		})
	}
}
