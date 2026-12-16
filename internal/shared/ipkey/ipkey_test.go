package ipkey

import "testing"

func TestPrefix(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"203.0.113.10", "203.0.113.10"},
		{"  203.0.113.10  ", "203.0.113.10"},
		{"::ffff:203.0.113.10", "203.0.113.10"},
		{"2001:0db8:abcd:0001::1", "2001:db8:abcd:1::/64"},
		{"2001:db8:abcd:1:ffff:ffff:ffff:ffff", "2001:db8:abcd:1::/64"},
		{"::1", "::/64"},
		{"not-an-ip", "not-an-ip"},
	}
	for _, tc := range cases {
		if got := Prefix(tc.in); got != tc.want {
			t.Errorf("Prefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
