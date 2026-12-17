package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
)

func capture(t *testing.T) (*bytes.Buffer, *bytes.Buffer, func()) {
	o, e := &bytes.Buffer{}, &bytes.Buffer{}
	so, se := Stdout, Stderr
	Stdout, Stderr = o, e
	return o, e, func() { Stdout, Stderr = so, se; i18n.SetLang("en") }
}

func TestOZ018_VersionHelpUnknown(t *testing.T) {
	o, e, done := capture(t)
	defer done()
	if Main([]string{"vigil", "version"}) != 0 || !strings.Contains(o.String(), core.Version) {
		t.Fatal(o.String())
	}
	o.Reset()
	if Main([]string{"vigil", "help"}) != 0 || !strings.Contains(o.String(), "version") || !strings.Contains(o.String(), "Usage") {
		t.Fatal(o.String())
	}
	if Main([]string{"vigil"}) != 0 {
		t.Fatal()
	}
	if Main([]string{"vigil", "nope"}) != ExitError || !strings.Contains(e.String(), "nope") {
		t.Fatal(e.String())
	}
	o.Reset()
	Main([]string{"vigil", "--lang", "tr", "help"})
	if !strings.Contains(o.String(), "Kullanım") {
		t.Fatal(o.String())
	}
}

func TestOZ018_RegisterAndDispatch(t *testing.T) {
	_, _, done := capture(t)
	defer done()
	var got []string
	Register(Command{Name: "zz-test", Summary: "x", Run: func(a []string) int { got = a; return 7 }})
	if Main([]string{"vigil", "zz-test", "-u", "x"}) != 7 || len(got) != 2 {
		t.Fatal(got)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate must panic")
		}
	}()
	Register(Command{Name: "zz-test", Run: func([]string) int { return 0 }})
}

func TestOZ018_BannerSilent(t *testing.T) {
	var b bytes.Buffer
	Banner(&b, true)
	if b.Len() != 0 {
		t.Fatal()
	}
	Banner(&b, false)
	if !strings.Contains(b.String(), "|___/") {
		t.Fatal(b.String())
	}
}

func TestOZ018_CommonFlags(t *testing.T) {
	_, _, done := capture(t)
	defer done()
	p := filepath.Join(t.TempDir(), "s.txt")
	os.WriteFile(p, []byte("example.com\n"), 0o600)
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	c := CommonFlags(fs)
	if err := fs.Parse([]string{"--scope", p, "-c", "5", "-rl", "7", "-timeout", "3s", "-fail-on", "medium", "--silent", "-format", "json", "-o", "o.json", "--lang", "tr"}); err != nil {
		t.Fatal(err)
	}
	o := c.Options()
	if o.Concurrency != 5 || o.RateLimit != 7 || o.Timeout != 3*time.Second || o.Lang != "tr" || !c.Silent || c.Format != "json" || c.Output != "o.json" {
		t.Fatal(o, c)
	}
	if i18n.Lang() != "tr" {
		t.Fatal()
	}
	g, err := c.Guard()
	if err != nil || g.Check("example.com") != nil || g.Check("evil.com") == nil {
		t.Fatal(err)
	}
	c.Scope = p + "missing"
	if _, err := c.Guard(); err == nil {
		t.Fatal("want error")
	}
	// defaults
	c2 := CommonFlags(flag.NewFlagSet("y", flag.ContinueOnError))
	if c2.Concurrency != 25 || c2.RateLimit != 50 || c2.FailOn != "high" {
		t.Fatal(c2)
	}
	if err := c2.Authorized; err {
		t.Fatal()
	}
}

func TestOZ018_ExitCodes(t *testing.T) {
	_, _, done := capture(t)
	defer done()
	c := &Common{FailOn: "high"}
	low := []core.Finding{{Severity: core.Low}}
	hi := []core.Finding{{Severity: core.Low}, {Severity: core.Critical}}
	if c.ExitCodeFor(nil) != 0 || c.ExitCodeFor(low) != 0 || c.ExitCodeFor(hi) != 1 {
		t.Fatal()
	}
	c.FailOn = "none"
	if c.ExitCodeFor(hi) != 0 {
		t.Fatal()
	}
	c.FailOn = "bogus"
	if c.ExitCodeFor(hi) != 2 {
		t.Fatal()
	}
}
