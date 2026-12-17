package scope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/vigil/pkg/i18n"
)

func sample() *Scope {
	return Parse([]string{
		"# comment", "example.com  # inline", "*.corp.test", "10.0.0.0/24", "192.168.1.5",
		"!admin.corp.test", "!10.0.0.9", "2001:db8::/32",
	})
}

func TestOZ002_Allows(t *testing.T) {
	s := sample()
	yes := []string{"example.com", "https://example.com/x?y=1", "example.com:8443", "http://a.corp.test", "x.y.corp.test:80",
		"10.0.0.7", "http://10.0.0.200:8080/", "192.168.1.5", "[2001:db8::1]:443", "EXAMPLE.com."}
	no := []string{"evil.com", "sub.example.com", "corp.test", "admin.corp.test", "https://admin.corp.test/", "10.0.1.1", "10.0.0.9",
		"192.168.1.6", "notexample.com", "", "2002::1"}
	for _, y := range yes {
		if !s.Allows(y) {
			t.Errorf("should allow %q", y)
		}
	}
	for _, n := range no {
		if s.Allows(n) {
			t.Errorf("should deny %q", n)
		}
	}
}

func TestOZ002_LoadAndGuard(t *testing.T) {
	p := filepath.Join(t.TempDir(), "scope.txt")
	os.WriteFile(p, []byte("example.com\n"), 0o600)
	s, err := Load(p)
	if err != nil || !s.Allows("example.com") {
		t.Fatal(err)
	}
	if _, err := Load(p + "x"); err == nil {
		t.Fatal("want error")
	}
	g := Guard{Scope: s}
	if g.Check("example.com") != nil || g.Check("evil.com") == nil {
		t.Fatal("guard scope")
	}
	if err := (Guard{}).Check("example.com"); err == nil || !strings.Contains(err.Error(), "--authorized") {
		t.Fatal(err)
	}
	if (Guard{Authorized: true}).Check("example.com") != nil {
		t.Fatal("authorized")
	}
	if (Guard{Authorized: true}).Check("") == nil {
		t.Fatal("empty target")
	}
	i18n.SetLang("tr")
	defer i18n.SetLang("en")
	if err := (Guard{}).Check("a.com"); err == nil || !strings.Contains(err.Error(), "kapsam") {
		t.Fatal(err)
	}
	ex := Guard{Scope: sample()}.Check("admin.corp.test")
	if ex == nil || !strings.Contains(ex.Error(), "hariç") {
		t.Fatal(ex)
	}
}

func TestOZ002_IsPrivate(t *testing.T) {
	for _, p := range []string{"127.0.0.1", "http://10.1.2.3/", "localhost:80", "192.168.0.1"} {
		if !IsPrivate(p) {
			t.Error(p)
		}
	}
	if IsPrivate("8.8.8.8") || IsPrivate("example.com") {
		t.Fatal()
	}
}
