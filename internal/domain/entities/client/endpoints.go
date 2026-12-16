package client

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func validAuthority(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") || strings.ContainsAny(u.Host, "*%") {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() {
			return false
		}
	} else {
		for _, label := range strings.Split(strings.TrimSuffix(u.Hostname(), "."), ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return false
			}
			for _, r := range label {
				if r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
					return false
				}
			}
		}
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return false
		}
	}
	return true
}

// ValidateEndpoints checks persisted syntax. The dispatcher policy additionally governs network access.
func ValidateEndpoints(origins, audiences []string, callback string, allowHTTP bool) error {
	for _, raw := range origins {
		u, err := url.Parse(raw)
		if err != nil || !validAuthority(u) || raw != u.Scheme+"://"+u.Host || ValidateRedirectURI(raw) != nil {
			return fmt.Errorf("%w: allowed_origins must contain origins without paths", ErrInvalidClientConfig)
		}
	}
	for _, aud := range audiences {
		if aud == "" || aud != strings.TrimSpace(aud) || strings.IndexFunc(aud, unicode.IsControl) >= 0 {
			return fmt.Errorf("%w: invalid audience", ErrInvalidClientConfig)
		}
	}
	if callback != "" {
		u, err := url.Parse(callback)
		if err != nil || !validAuthority(u) || strings.Contains(callback, "#") || strings.IndexFunc(callback, unicode.IsSpace) >= 0 || (u.Scheme != "https" && (!allowHTTP || u.Scheme != "http")) {
			return fmt.Errorf("%w: invalid backchannel_logout_uri", ErrInvalidClientConfig)
		}
	}
	return nil
}
