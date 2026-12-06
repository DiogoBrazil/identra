package oidc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	zcrypto "github.com/zitadel/oidc/v3/pkg/crypto"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const backChannelLogoutEventURI = "http://schemas.openid.net/event/backchannel-logout"

var ErrSSRFBlocked = errors.New("outbound callback URL blocked by anti-SSRF policy")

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
			// Connect specifically to the validated first IP to prevent DNS rebinding TOCTOU.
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

func isBlockedAddr(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

// LogoutTokenClaims implements OpenID Connect Back-Channel Logout 1.0 §2.4 (explicitly omitting nonce).
type LogoutTokenClaims struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub,omitempty"`
	Audience  []string       `json:"aud"`
	IssuedAt  int64          `json:"iat"`
	JTI       string         `json:"jti"`
	SessionID string         `json:"sid,omitempty"`
	Events    map[string]any `json:"events"`
}

// SignLogoutToken generates a signed Back-Channel Logout Token JWT for a client.
func SignLogoutToken(key op.SigningKey, issuer, subject, audience, sessionID string) (string, error) {
	signer, err := op.SignerFromKey(key)
	if err != nil {
		return "", err
	}
	claims := LogoutTokenClaims{
		Issuer:    issuer,
		Subject:   subject,
		Audience:  []string{audience},
		IssuedAt:  time.Now().UTC().Unix(),
		JTI:       uuid.NewString(),
		SessionID: sessionID,
		Events: map[string]any{
			backChannelLogoutEventURI: map[string]any{},
		},
	}
	return zcrypto.Sign(claims, signer)
}

func signJSONClaims(signer jose.Signer, claims any) (string, error) {
	return zcrypto.Sign(claims, signer)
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("back-channel logout endpoint returned status %d", resp.StatusCode)
	}
	return nil
}
