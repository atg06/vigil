package scope

import (
	"os"
	"path/filepath"
	"testing"
)

// OZ-002: attempts to smuggle an out-of-scope or excluded host past the lock.
func TestOZ002_BypassAttempts(t *testing.T) {
	s := Parse([]string{"*.example.com", "good.com", "10.0.0.0/8", "::1", "!admin.example.com", "!*.internal.example.com."})
	deny := []string{
		"http://a.example.com@evil.com/", "a.example.com@evil.com", "http://good.com:80@evil.com",
		"http://evil.com#@a.example.com", "http://evil.com?.a.example.com", "http://evil.com\\@a.example.com/",
		"a.example.com%2eevil.com", "a.example.com .evil.com", "a.example.com\x00.evil.com",
		"\uff41dmin.example.com", "http://\uff41dmin.example.com/", // fullwidth 'a' is IDNA-mapped by HTTP clients
		"b\u00fccher.example.com", // non-ASCII must be given as punycode
		"ADMIN.example.com", "admin.example.com.", "http://Admin.Example.Com:8080/x",
		"x.internal.example.com", "x.internal.example.com.", "a.b.internal.example.com:443",
		"example.com", "evil.com", "notgood.com", "good.com.evil.com",
		"010.0.0.1", "http://0x0a.0.0.1/", "2130706433", "[::2]:80", "::1:80:x",
		"http://[::ffff:11.0.0.1]/",
	}
	for _, d := range deny {
		if s.Allows(d) {
			t.Errorf("must deny %q (host=%q)", d, Host(d))
		}
	}
	allow := []string{
		"GOOD.com.", "good.com:8443", "http://user:pw@good.com/x", "evil.com@good.com", "https://a.example.com/",
		"10.9.8.7", "10.9.8.7:22", "[::1]:443", "http://[::1]/", "::1", "http://[::ffff:10.1.1.1]/", "x.y.example.com",
	}
	for _, a := range allow {
		if !s.Allows(a) {
			t.Errorf("must allow %q (host=%q)", a, Host(a))
		}
	}
}

func TestOZ002_HostNormalisation(t *testing.T) {
	cases := map[string]string{
		"HTTP://EXAMPLE.com./x": "example.com", "example.com:80": "example.com", "user@host.test": "host.test",
		"[::1]:80": "::1", "fe80::1%eth0": "fe80::1", "a b.com": "", "a\\b.com": "", "caf\u00e9.com": "", "a.com%2e.evil": "",
	}
	for in, want := range cases {
		if got := Host(in); got != want {
			t.Errorf("Host(%q)=%q want %q", in, got, want)
		}
	}
}

// A malformed rule must be an error, never silently dropped (a dropped "!rule" would widen the scope).
func TestOZ002_LoadRejectsInvalidRules(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"!10.0.0.0/33\n", "example.com\n!bad host!\n", "10.0.0/8\n", "*.\n", "caf\u00e9.com\n"} {
		p := filepath.Join(dir, "s.txt")
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("Load(%q) should fail", bad)
		}
	}
	p := filepath.Join(dir, "ok.txt")
	os.WriteFile(p, []byte("# c\n\nexample.com # trailing\n!*.x.example.com.\n"), 0o600)
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
}

func TestOZ002_IsPrivateMappedIPv6(t *testing.T) {
	for _, h := range []string{"::ffff:127.0.0.1", "[::ffff:10.0.0.1]:80", "fe80::1%eth0", "LOCALHOST."} {
		if !IsPrivate(h) {
			t.Errorf("%q should be private", h)
		}
	}
	if IsPrivate("8.8.8.8") {
		t.Fatal("public")
	}
}
