package httpsec

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	oidcentity "github.com/DiogoBrazil/identra/internal/domain/entities/oidc"
)

var (
	// ErrInvalidRequestTarget indicates an ambiguous, malformed, or mismatched public HTTP target.
	ErrInvalidRequestTarget = errors.New("invalid request target")
)

type targetErrorKey struct{}

// WithTargetError stores any strict host/proxy validation error captured before route prefix stripping.
func WithTargetError(ctx context.Context, err error) context.Context {
	if err == nil {
		return ctx
	}
	return context.WithValue(ctx, targetErrorKey{}, err)
}

// TargetErrorFromContext returns the strict request target validation error if any.
func TargetErrorFromContext(ctx context.Context) error {
	err, _ := ctx.Value(targetErrorKey{}).(error)
	return err
}

// ValidatePathSafety rejects ambiguous path encodings (//, \, .., %2f, %5c, NUL, controls)
// before any routing or prefix stripping runs.
func ValidatePathSafety(r *http.Request) error {
	if r == nil || r.URL == nil {
		return invalidTarget("missing request URL")
	}
	if r.URL.Fragment != "" || r.URL.RawFragment != "" {
		return invalidTarget("URI fragments are not permitted")
	}
	check := func(raw string) error {
		if raw == "" || raw[0] != '/' {
			return invalidTarget("request path must start with /")
		}
		lower := strings.ToLower(raw)
		if strings.Contains(raw, "//") || strings.Contains(raw, "\\") ||
			strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
			return invalidTarget("ambiguous path encoding")
		}
		for i := 0; i < len(raw); i++ {
			b := raw[i]
			if b < 0x20 || b == 0x7f {
				return invalidTarget("control character in path")
			}
		}
		for seg := range strings.SplitSeq(raw, "/") {
			if seg == ".." || seg == "." {
				return invalidTarget("dot path segments are not permitted")
			}
		}
		return nil
	}

	// Routing uses the decoded path. Check it as well so escaped dot segments
	// and control characters cannot change meaning across the proxy boundary.
	if err := check(r.URL.Path); err != nil {
		return err
	}
	if err := check(r.URL.EscapedPath()); err != nil {
		return err
	}
	if r.RequestURI != "" {
		rawTarget := r.RequestURI
		if q := strings.IndexByte(rawTarget, '?'); q >= 0 {
			rawTarget = rawTarget[:q]
		}
		if strings.Contains(rawTarget, "#") {
			return invalidTarget("URI fragments are not permitted")
		}
		// httptest.NewRequest (and HTTP/1.1 absolute-form) includes scheme://authority in RequestURI.
		if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "https://") {
			if idx := strings.Index(rawTarget, "://"); idx >= 0 {
				rest := rawTarget[idx+3:]
				if slash := strings.IndexByte(rest, '/'); slash >= 0 {
					rawTarget = rest[slash:]
				} else {
					rawTarget = "/"
				}
			}
		}
		if err := check(rawTarget); err != nil {
			return err
		}
	}
	return nil
}

// ExtractPublicTarget builds the canonical RequestTarget from the public base URL and incoming
// HTTP request BEFORE any /realms/{slug} path stripping occurs. It also validates Host and
// X-Forwarded-* headers against publicBaseURL and trustedProxies; mismatches return both the
// canonical public target and ErrInvalidRequestTarget so callers decide when to fail strictly.
func ExtractPublicTarget(r *http.Request, publicBaseURL string, trustedProxies []netip.Prefix) (oidcentity.RequestTarget, error) {
	if err := ValidatePathSafety(r); err != nil {
		return oidcentity.RequestTarget{}, err
	}
	base, err := url.Parse(strings.TrimRight(publicBaseURL, "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return oidcentity.RequestTarget{}, invalidTarget("invalid configured public base URL")
	}
	pubScheme := strings.ToLower(base.Scheme)
	pubAuthority, err := normalizeAuthority(base.Host, pubScheme)
	if err != nil {
		return oidcentity.RequestTarget{}, invalidTarget("invalid public authority")
	}

	target := oidcentity.RequestTarget{
		Method:      r.Method,
		Scheme:      pubScheme,
		Authority:   pubAuthority,
		EscapedPath: r.URL.EscapedPath(),
		RawQuery:    r.URL.RawQuery,
	}

	if len(r.Header.Values("Host")) > 1 {
		return target, invalidTarget("multiple Host headers")
	}
	peerTrusted := isTrustedProxyAddr(r.RemoteAddr, trustedProxies)

	xfHosts := r.Header.Values("X-Forwarded-Host")
	xfProtos := r.Header.Values("X-Forwarded-Proto")
	fwdHeaders := r.Header.Values("Forwarded")

	if !peerTrusted {
		if len(xfHosts) > 0 || len(xfProtos) > 0 || len(fwdHeaders) > 0 {
			return target, invalidTarget("forwarded headers from untrusted peer")
		}
		reqAuth, err := normalizeAuthority(r.Host, pubScheme)
		if err != nil || reqAuth != pubAuthority {
			return target, invalidTarget("host authority mismatch")
		}
		return target, nil
	}

	// Trusted proxy: validate X-Forwarded-Proto (if present) and X-Forwarded-Host (or Host).
	if len(xfProtos) > 1 {
		return target, invalidTarget("multiple X-Forwarded-Proto headers")
	}
	if len(xfProtos) == 1 {
		proto := strings.ToLower(strings.TrimSpace(xfProtos[0]))
		if proto != pubScheme {
			return target, invalidTarget("forwarded scheme mismatch")
		}
	}
	if len(xfHosts) > 1 {
		return target, invalidTarget("multiple X-Forwarded-Host headers")
	}
	effectiveHost := r.Host
	if len(xfHosts) == 1 {
		rawXF := strings.TrimSpace(xfHosts[0])
		if rawXF == "" || strings.Contains(rawXF, ",") {
			return target, invalidTarget("invalid X-Forwarded-Host header")
		}
		effectiveHost = rawXF
	}
	reqAuth, err := normalizeAuthority(effectiveHost, pubScheme)
	if err != nil || reqAuth != pubAuthority {
		return target, invalidTarget("forwarded authority mismatch")
	}
	return target, nil
}

// EffectiveHost returns the authority the client addressed: the single X-Forwarded-Host value
// when the peer is a trusted proxy (which may rewrite Host for its upstream, e.g. HTTPS
// upstreams), otherwise the Host header. It only selects a value for routing; ExtractPublicTarget
// still validates the request strictly.
func EffectiveHost(r *http.Request, trustedProxies []netip.Prefix) string {
	if xf := r.Header.Values("X-Forwarded-Host"); len(xf) == 1 && isTrustedProxyAddr(r.RemoteAddr, trustedProxies) {
		if v := strings.TrimSpace(xf[0]); v != "" && !strings.Contains(v, ",") {
			return v
		}
	}
	return r.Host
}

func normalizeAuthority(rawHost, scheme string) (string, error) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\@#? ") {
		return "", errors.New("invalid authority")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		// No explicit port
		return strings.ToLower(trimmed), nil
	}
	if port == "" {
		return "", errors.New("empty port")
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			return "[" + strings.ToLower(host) + "]", nil
		}
		return strings.ToLower(host), nil
	}
	if strings.Contains(host, ":") {
		return "[" + strings.ToLower(host) + "]:" + port, nil
	}
	return strings.ToLower(host) + ":" + port, nil
}

func isTrustedProxyAddr(remoteAddr string, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 || remoteAddr == "" {
		return false
	}
	var ip netip.Addr
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		ip = ap.Addr().Unmap()
	} else if a, err := netip.ParseAddr(remoteAddr); err == nil {
		ip = a.Unmap()
	} else {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func invalidTarget(reason string) error {
	return errors.Join(ErrInvalidRequestTarget, errors.New(reason))
}
