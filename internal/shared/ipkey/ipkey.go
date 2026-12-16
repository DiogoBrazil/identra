// Package ipkey normalizes client IP addresses into canonical rate-limiting prefix keys
// (IPv4 /32 and IPv6 /64) so IPv6 address rotation within a /64 allocation shares a single bucket.
package ipkey

import (
	"net/netip"
	"strings"
)

// Prefix converts a client IP string into a normalized rate-limit prefix key:
// - IPv4 (including IPv4-mapped IPv6) -> canonical IPv4 string (e.g. "203.0.113.10")
// - IPv6 -> canonical /64 prefix (e.g. "2001:db8:abcd:1::/64")
// - Unparseable / empty -> trimmed raw string.
func Prefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix := netip.PrefixFrom(addr, 64).Masked()
	return prefix.String()
}
