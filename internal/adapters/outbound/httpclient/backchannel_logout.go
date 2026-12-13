// Package httpclient implements SSRF-hardened outbound HTTP adapters (e.g., OIDC Back-Channel Logout).
package httpclient

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"uuid"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/DiogoBrazil/identra/internal/application/port/outbound"
)

const backChannelLogoutEventURI = "http://schemas.openid.net/event/backchannel-logout"

var ErrSSRFBlocked = errors.New("outbound callback URL blocked by anti-SSRF policy")

var _ outbound.BackChannelLogoutDispatcher = (*BackChannelLogoutDispatcher)(nil)

// ValidateSafeCallbackURL checks scheme and resolves host IPs to reject private/loopback/link-local targets.
func ValidateSafeCallbackURL(rawURL string, allowHTTP bool) error {
	if rawURL == "" {
		return errors.New("empty callback URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: malformed URL", ErrSSRFBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return fmt.Errorf("%w: scheme %q not permitted", ErrSSRFBlocked, u.Scheme)
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("%w: localhost is forbidden", ErrSSRFBlocked)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedAddr(addr) {
			return fmt.Errorf("%w: IP %s is in a blocked range", ErrSSRFBlocked, addr)
		}
		return nil
	}
	return nil
}

// NewSafeHTTPClient builds an http.Client whose dialer resolves DNS and rejects private,
// loopback, link-local, multicast, and unspecified IP addresses to mitigate SSRF.
func NewSafeHTTPClient(allowHTTP bool) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%w: DNS lookup failed", ErrSSRFBlocked)
			}
			for _, ip := range ips {
				if isBlockedAddr(ip) {
					return nil, fmt.Errorf("%w: resolved IP %s blocked", ErrSSRFBlocked, ip)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// blockedPrefixes are special-purpose ranges (RFC 6890 and IANA registries) that the stdlib
// predicates below do not cover. NAT64 prefixes are listed because they reach IPv4 hosts, private
// ones included, through a translator.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT shared space
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes broadcast
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
}

func isBlockedAddr(addr netip.Addr) bool {
	// A zoned address (fe80::1%eth0) never matches netip.Prefix.Contains, which would let it slip past
	// blockedPrefixes; a scoped address is never a public endpoint, so refuse it outright.
	if addr.Zone() != "" {
		return true
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

const (
	// logoutTokenType is the JWS "typ" recommended by OpenID Connect Back-Channel Logout 1.0 §2.4,
	// so the token cannot be mistaken for an ID token.
	logoutTokenType = "logout+jwt"
	// logoutTokenTTL bounds how long a captured logout token could be replayed.
	logoutTokenTTL = 2 * time.Minute
)

// LogoutTokenClaims implements OpenID Connect Back-Channel Logout 1.0 §2.4 (explicitly omitting nonce).
type LogoutTokenClaims struct {
	Issuer     string         `json:"iss"`
	Subject    string         `json:"sub,omitempty"`
	Audience   []string       `json:"aud"`
	IssuedAt   int64          `json:"iat"`
	Expiration int64          `json:"exp"`
	JTI        string         `json:"jti"`
	SessionID  string         `json:"sid,omitempty"`
	Events     map[string]any `json:"events"`
}

// BackChannelLogoutDispatcher dispatches signed logout tokens to registered RP URIs safely.
type BackChannelLogoutDispatcher struct {
	httpClient *http.Client
	allowHTTP  bool
}

// NewBackChannelLogoutDispatcher constructs a dispatcher guarded against SSRF.
func NewBackChannelLogoutDispatcher(allowHTTP bool) *BackChannelLogoutDispatcher {
	return &BackChannelLogoutDispatcher{
		httpClient: NewSafeHTTPClient(allowHTTP),
		allowHTTP:  allowHTTP,
	}
}

// SignLogoutToken generates an ES256 signed Back-Channel Logout Token JWT for a client.
func (d *BackChannelLogoutDispatcher) SignLogoutToken(issuer, clientID, subject, sid string, kid string, priv *ecdsa.PrivateKey) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: priv},
		(&jose.SignerOptions{}).WithType(logoutTokenType).WithHeader(jose.HeaderKey("kid"), kid),
	)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	claims := LogoutTokenClaims{
		Issuer:     issuer,
		Subject:    subject,
		Audience:   []string{clientID},
		IssuedAt:   now.Unix(),
		Expiration: now.Add(logoutTokenTTL).Unix(),
		JTI:        uuid.NewV7().String(),
		SessionID:  sid,
		Events: map[string]any{
			backChannelLogoutEventURI: map[string]any{},
		},
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// Dispatch sends a Back-Channel Logout POST to targetURI after SSRF validation.
func (d *BackChannelLogoutDispatcher) Dispatch(ctx context.Context, targetURI, logoutToken string) error {
	if err := ValidateSafeCallbackURL(targetURI, d.allowHTTP); err != nil {
		return err
	}
	form := url.Values{"logout_token": {logoutToken}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURI, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drain a bounded amount so the keep-alive connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("back-channel logout endpoint returned status %d", resp.StatusCode)
	}
	return nil
}
