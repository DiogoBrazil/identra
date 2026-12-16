package clientip

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestFromIgnoresForwardedHeadersSpoofedByTheClient(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name, remote, xff, realIP, want string
	}{
		{name: "direct client ignores headers", remote: "203.0.113.7:4000", xff: "1.2.3.4", want: "203.0.113.7"},
		{name: "direct ipv4-mapped ipv6 is unmapped", remote: "[::ffff:203.0.113.7]:4000", want: "203.0.113.7"},
		{name: "trusted proxy appends the real client", remote: "10.0.0.2:80", xff: "203.0.113.9", want: "203.0.113.9"},
		{name: "forged leftmost entry is skipped", remote: "10.0.0.2:80", xff: "1.2.3.4, 203.0.113.9", want: "203.0.113.9"},
		{name: "chain of trusted proxies", remote: "10.0.0.2:80", xff: "198.51.100.5, 10.0.0.9, 10.0.0.3", want: "198.51.100.5"},
		{name: "garbage entry stops at proxy", remote: "10.0.0.2:80", xff: "not-an-ip", want: "10.0.0.2"},
		{name: "x-real-ip without xff is ignored to prevent spoofing", remote: "10.0.0.2:80", realIP: "198.51.100.8", want: "10.0.0.2"},
		{name: "only proxies in chain", remote: "10.0.0.2:80", xff: "10.0.0.5", want: "10.0.0.5"},
		{name: "ipv6 client through trusted proxy", remote: "10.0.0.2:80", xff: "2001:0db8:abcd:0001::9", want: "2001:db8:abcd:1::9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.remote
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.realIP != "" {
				r.Header.Set("X-Real-IP", tc.realIP)
			}
			if got := From(r, proxies); got != tc.want {
				t.Fatalf("From() = %q, want %q", got, tc.want)
			}
		})
	}
}
