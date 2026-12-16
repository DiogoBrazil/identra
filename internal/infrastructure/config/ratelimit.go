package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// RateLimitRuleOverride holds optional per-policy/dimension overrides loaded from environment variables.
type RateLimitRuleOverride struct {
	RatePerSec *float64
	Burst      *int
}

// RateLimitConfig holds centralized rate-limiting parameters loaded from the environment.
type RateLimitConfig struct {
	Enabled          bool
	SharedStore      string // "postgres" (default) | "memory"
	MemoryMaxBuckets int
	PostgresTimeout  time.Duration
	// Overrides maps "<policy>:<dimension>" (e.g. "oidc.token:client") to optional Rate/Burst overrides.
	Overrides map[string]RateLimitRuleOverride
}

// KnownRateLimitOverrideSpecs enumerates the supported policy/dimension keys for environment overrides:
// RATE_LIMIT_POLICY_<ENV_KEY>_RATE (e.g. "20/s", "120/1m", "1/60s") and _BURST (positive integer).
var knownRateLimitOverrideSpecs = []struct {
	envKey    string
	policy    string
	dimension string
}{
	{"AUTH_LOGIN_VOLUME_IP", "auth.login.volume", "ip_prefix"},
	{"AUTH_LOGIN_FAIL_IP_ID", "auth.login.fail", "ip_id"},
	{"AUTH_LOGIN_FAIL_ID", "auth.login.fail", "id"},
	{"AUTH_LOGIN_FAIL_USER", "auth.login.fail_user", "user"},
	{"AUTH_REGISTER_IP", "auth.register", "ip_prefix"},
	{"AUTH_REGISTER_EMAIL", "auth.register", "email"},
	{"AUTH_RECOVERY_REQUEST_IP", "auth.recovery.request", "ip_prefix"},
	{"AUTH_RECOVERY_REQUEST_ID", "auth.recovery.request", "id"},
	{"AUTH_RECOVERY_USER", "auth.recovery.user", "user"},
	{"AUTH_VERIFY_RESEND_USER", "auth.verify.resend", "user"},
	{"AUTH_VERIFY_RESEND_IP", "auth.verify.resend", "ip_prefix"},
	{"AUTH_VERIFY_RESEND_PUBLIC_IP", "auth.verify.resend_public", "ip_prefix"},
	{"AUTH_VERIFY_RESEND_PUBLIC_ID", "auth.verify.resend_public", "id"},
	{"AUTH_EMAIL_CHANGE_REQUEST_USER", "auth.email_change.request", "user"},
	{"AUTH_EMAIL_CHANGE_REQUEST_IP", "auth.email_change.request", "ip_prefix"},
	{"AUTH_EMAIL_CHANGE_RESEND_USER", "auth.email_change.resend", "user"},
	{"AUTH_EMAIL_CHANGE_RESEND_IP", "auth.email_change.resend", "ip_prefix"},
	{"AUTH_MFA_USER", "auth.mfa.verify", "user"},
	{"AUTH_MFA_IP", "auth.mfa.verify", "ip_prefix"},
	{"AUTH_ACCOUNT_REAUTH_USER", "auth.account.reauth", "user"},
	{"AUTH_ACCOUNT_REAUTH_SESSION", "auth.account.reauth", "session"},
	{"AUTH_ACCOUNT_REAUTH_IP", "auth.account.reauth", "ip_prefix"},
	{"OIDC_AUTHORIZE_IP", "oidc.authorize", "ip_prefix"},
	{"OIDC_AUTHORIZE_CLIENT", "oidc.authorize", "client"},
	{"OIDC_TOKEN_IP", "oidc.token", "ip_prefix"},
	{"OIDC_TOKEN_CLIENT", "oidc.token", "client"},
	{"OIDC_INTROSPECT_IP", "oidc.introspect", "ip_prefix"},
	{"OIDC_INTROSPECT_CLIENT", "oidc.introspect", "client"},
	{"OIDC_REVOKE_IP", "oidc.revoke", "ip_prefix"},
	{"OIDC_REVOKE_CLIENT", "oidc.revoke", "client"},
	{"OIDC_USERINFO_IP", "oidc.userinfo", "ip_prefix"},
	{"OIDC_USERINFO_SUB", "oidc.userinfo", "sub"},
	{"MGMT_READ_IP", "mgmt.read", "ip_prefix"},
	{"MGMT_READ_CLIENT", "mgmt.read", "client"},
	{"MGMT_WRITE_IP", "mgmt.write", "ip_prefix"},
	{"MGMT_WRITE_CLIENT", "mgmt.write", "client"},
	{"ADMIN_LOGIN_VOLUME_IP", "admin.login.volume", "ip_prefix"},
	{"ADMIN_LOGIN_FAIL_IP_ID", "admin.login.fail", "ip_id"},
	{"ADMIN_LOGIN_FAIL_ID", "admin.login.fail", "id"},
	{"ADMIN_MFA_ADMIN", "admin.mfa.verify", "admin"},
	{"ADMIN_MFA_IP", "admin.mfa.verify", "ip_prefix"},
	{"ADMIN_API_READ_ADMIN", "admin.api.read", "admin"},
	{"ADMIN_API_WRITE_ADMIN", "admin.api.write", "admin"},
	{"ADMIN_UNAUTH_IP", "admin.unauth", "ip_prefix"},
	{"PUBLIC_READ_IP", "public.read", "ip_prefix"},
}

func loadRateLimitConfig(lookupEnv func(string) (string, bool)) (RateLimitConfig, error) {
	cfg := RateLimitConfig{
		Enabled:          true,
		SharedStore:      "postgres",
		MemoryMaxBuckets: 65536,
		PostgresTimeout:  250 * time.Millisecond,
		Overrides:        make(map[string]RateLimitRuleOverride),
	}

	if raw, ok := lookupEnv("RATE_LIMIT_ENABLED"); ok && strings.TrimSpace(raw) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return RateLimitConfig{}, fmt.Errorf("invalid RATE_LIMIT_ENABLED value %q: %w", raw, err)
		}
		cfg.Enabled = b
	}
	if raw, ok := lookupEnv("RATE_LIMIT_SHARED_STORE"); ok && strings.TrimSpace(raw) != "" {
		cfg.SharedStore = strings.ToLower(strings.TrimSpace(raw))
	}
	if raw, ok := lookupEnv("RATE_LIMIT_MEMORY_MAX_BUCKETS"); ok && strings.TrimSpace(raw) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 64 {
			return RateLimitConfig{}, fmt.Errorf("invalid RATE_LIMIT_MEMORY_MAX_BUCKETS %q: must be integer >= 64", raw)
		}
		cfg.MemoryMaxBuckets = n
	}
	if raw, ok := lookupEnv("RATE_LIMIT_PG_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || d <= 0 {
			return RateLimitConfig{}, fmt.Errorf("invalid RATE_LIMIT_PG_TIMEOUT %q: must be positive duration", raw)
		}
		cfg.PostgresTimeout = d
	}

	for _, spec := range knownRateLimitOverrideSpecs {
		rateEnv := "RATE_LIMIT_POLICY_" + spec.envKey + "_RATE"
		burstEnv := "RATE_LIMIT_POLICY_" + spec.envKey + "_BURST"
		var ov RateLimitRuleOverride
		var hasAny bool
		if raw, ok := lookupEnv(rateEnv); ok && strings.TrimSpace(raw) != "" {
			r, err := parseRateSpec(raw)
			if err != nil {
				return RateLimitConfig{}, fmt.Errorf("invalid %s %q: %w", rateEnv, raw, err)
			}
			ov.RatePerSec = &r
			hasAny = true
		}
		if raw, ok := lookupEnv(burstEnv); ok && strings.TrimSpace(raw) != "" {
			b, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || b <= 0 {
				return RateLimitConfig{}, fmt.Errorf("invalid %s %q: must be positive integer", burstEnv, raw)
			}
			ov.Burst = &b
			hasAny = true
		}
		if hasAny {
			cfg.Overrides[spec.policy+":"+spec.dimension] = ov
		}
	}

	return cfg, nil
}

// parseRateSpec parses expressions like "20/s", "120/1m", "1/60s", "5/5m", or plain float tokens/sec ("10").
func parseRateSpec(raw string) (float64, error) {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "/") {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, fmt.Errorf("expected positive number or <count>/<duration>")
		}
		return v, nil
	}
	parts := strings.SplitN(s, "/", 2)
	count, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	if err != nil || count <= 0 || math.IsNaN(count) || math.IsInf(count, 0) {
		return 0, fmt.Errorf("invalid count %q", parts[0])
	}
	durStr := strings.TrimSpace(parts[1])
	switch durStr {
	case "s", "sec":
		durStr = "1s"
	case "m", "min":
		durStr = "1m"
	case "h", "hr":
		durStr = "1h"
	}
	d, err := time.ParseDuration(durStr)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", parts[1])
	}
	return count / d.Seconds(), nil
}
