// Package clientip resolves the client address of an HTTP request behind trusted reverse proxies.
package clientip

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// From returns the canonical client IP for r. Forwarding headers (X-Forwarded-For only) are honored
// strictly when the direct TCP peer belongs to trusted. X-Forwarded-For is read from the right
// (the end appended by our own proxies), and the first address outside trusted wins; entries
// further left are client-supplied and may be forged. X-Real-IP is intentionally ignored because
// Caddy and ADR-0011 standardize exclusively on X-Forwarded-For.
func From(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	remote = remote.Unmap()
	if !isTrusted(remote, trusted) {
		return remote.String()
	}
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		hops := strings.Split(strings.Join(xff, ","), ",")
		client := remote
		for i := len(hops) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			addr = addr.Unmap()
			client = addr
			if !isTrusted(addr, trusted) {
				break
			}
		}
		return client.String()
	}
	return remote.String()
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
