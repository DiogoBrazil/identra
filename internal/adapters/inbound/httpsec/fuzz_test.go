package httpsec

import (
	"net/http"
	"net/url"
	"testing"
)

func FuzzSingleMember(f *testing.F) {
	for _, seed := range []string{
		`sig1=:YWJj:`,
		`sig1=:YWJj:, sig1=:ZGVm:`,
		`sig1=:YWJj:;created=1`,
		``,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, value string) {
		headers := make(http.Header)
		headers.Add("Signature", value)
		_, _ = singleMember(headers, "Signature")
	})
}

func FuzzValidatePathSafety(f *testing.F) {
	for _, seed := range []string{"/", "/api/users", "/a//b", "/a/%2e%2e/b", "/a\\b", ""} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, path string) {
		req := &http.Request{
			URL:        &url.URL{Path: path},
			RequestURI: path,
		}
		_ = ValidatePathSafety(req)
	})
}

func FuzzNormalizeAuthority(f *testing.F) {
	for _, seed := range [][2]string{
		{"sso.example.test", "https"},
		{"sso.example.test:443", "https"},
		{"[::1]:8080", "http"},
		{"user@example.test", "https"},
	} {
		f.Add(seed[0], seed[1])
	}

	f.Fuzz(func(t *testing.T, host, scheme string) {
		_, _ = normalizeAuthority(host, scheme)
	})
}
