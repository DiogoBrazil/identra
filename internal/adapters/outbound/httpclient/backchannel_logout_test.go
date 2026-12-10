package httpclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLogoutTokenIsTypedAndExpires(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := NewBackChannelLogoutDispatcher(false).SignLogoutToken("https://sso.example.test/realms/a", "app", "user-1", "sid-1", "kid-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(raw, ".")
	decode := func(seg string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(seg)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	header, claims := decode(parts[0]), decode(parts[1])
	if header["typ"] != "logout+jwt" {
		t.Fatalf("logout token typ = %v, want logout+jwt", header["typ"])
	}
	iat, _ := claims["iat"].(float64)
	exp, ok := claims["exp"].(float64)
	if !ok || exp <= iat || time.Duration(exp-iat)*time.Second > 2*time.Minute {
		t.Fatalf("logout token must expire shortly after issue: iat=%v exp=%v", claims["iat"], claims["exp"])
	}
}

func TestBlockedAddressesCoverNonPublicRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
		"100.64.0.1", "0.1.2.3", "192.0.0.8", "198.18.0.1", "198.19.255.255", "240.0.0.1", "255.255.255.255",
		"::1", "fc00::1", "fe80::1", "64:ff9b::a9fe:a9fe", "2001:db8::1", "::ffff:127.0.0.1",
		"64:ff9b::a9fe:a9fe%eth0", "2606:4700::1111%eth0", // zones defeat netip.Prefix.Contains
	}
	for _, s := range blocked {
		if !isBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "203.0.114.1", "2606:4700::1111"} {
		if isBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s is public and must be reachable", s)
		}
	}
}
