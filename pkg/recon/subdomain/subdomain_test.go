package subdomain

// OZ-008

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

type fakeResolver struct {
	hosts    map[string][]string
	cnames   map[string]string
	wildcard []string // answers for any *.wild.test name not otherwise listed
	wildZone string
}

func (f *fakeResolver) LookupHost(_ context.Context, name string) ([]string, error) {
	if ips, ok := f.hosts[name]; ok {
		return ips, nil
	}
	if f.wildZone != "" && strings.HasSuffix(name, "."+f.wildZone) {
		return f.wildcard, nil
	}
	return nil, errors.New("no such host")
}

func (f *fakeResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	if c, ok := f.cnames[name]; ok {
		return c + ".", nil
	}
	return name + ".", nil
}

const crtFixture = `[
 {"common_name":"www.example.com","name_value":"www.example.com\nexample.com"},
 {"common_name":"*.example.com","name_value":"*.example.com\nAPI.example.com"},
 {"common_name":"dev.example.com","name_value":"dev.example.com"},
 {"common_name":"dev.example.com","name_value":"dev.example.com"},
 {"common_name":"a.b.example.com","name_value":"*.b.example.com\na.b.example.com"},
 {"common_name":"evil.com","name_value":"www.example.com.evil.com\nnotexample.com\nuser@example.com"},
 {"common_name":"mail.example.org","name_value":"mail.example.org"}
]`

func TestOZ008_ParseCrtSh(t *testing.T) {
	got, err := ParseCrtSh([]byte(crtFixture), "Example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.b.example.com", "api.example.com", "b.example.com", "dev.example.com", "www.example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", got, want)
	}
	if _, err := ParseCrtSh([]byte("<html>rate limited</html>"), "example.com"); err == nil {
		t.Fatal("invalid json must fail")
	}
	if got, err := ParseCrtSh([]byte("[]"), "example.com"); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}

func TestOZ008_DefaultWordlist(t *testing.T) {
	w := DefaultWordlist()
	if len(w) < 150 {
		t.Fatalf("wordlist has %d words", len(w))
	}
	seen := map[string]bool{}
	for _, x := range w {
		if seen[x] || x != strings.ToLower(x) || strings.ContainsAny(x, " .") {
			t.Fatalf("bad word %q", x)
		}
		seen[x] = true
	}
	for _, must := range []string{"www", "mail", "api", "dev", "staging", "admin"} {
		if !seen[must] {
			t.Fatalf("missing %s", must)
		}
	}
	if got := ParseWordlist("# c\nWWW\n\nwww\n api  # x\n"); strings.Join(got, ",") != "www,api" {
		t.Fatal(got)
	}
}

func TestOZ008_BruteAndSinkFindings(t *testing.T) {
	r := &fakeResolver{
		hosts: map[string][]string{
			"www.example.com": {"192.0.2.10"}, "api.example.com": {"192.0.2.11", "192.0.2.12"},
			"shop.example.com": {"192.0.2.20"},
		},
		cnames: map[string]string{"shop.example.com": "acme.myshopify.com", "ghost.example.com": "gone.herokuapp.com"},
	}
	col := &core.Collector{}
	res, err := Enumerate(context.Background(), "example.com.", Config{
		Resolver: r, Wordlist: []string{"www", "api", "shop", "nothing", "ghost"}, Dangling: true,
	}, col)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, x := range res {
		names = append(names, x.Name)
	}
	if strings.Join(names, ",") != "api.example.com,ghost.example.com,shop.example.com,www.example.com" {
		t.Fatalf("names %v", names)
	}
	var tk, found int
	for _, f := range col.Findings() {
		if f.Module != "subdomain" || f.Severity != core.Info {
			t.Fatalf("bad finding %+v", f)
		}
		switch f.ID {
		case "subdomain-found":
			found++
		case "subdomain-takeover-fingerprint":
			tk++
			if f.Meta["cname"] == "" || f.Remediation == "" {
				t.Fatalf("takeover finding %+v", f)
			}
		}
	}
	if found != 4 || tk != 2 {
		t.Fatalf("found=%d takeover=%d", found, tk)
	}
	// Without Dangling the unresolved CNAME-only name is not reported.
	res, _ = Enumerate(context.Background(), "example.com", Config{Resolver: r, Wordlist: []string{"www", "ghost"}}, nil)
	if len(res) != 1 {
		t.Fatalf("%v", res)
	}
}

func TestOZ008_Wildcard(t *testing.T) {
	r := &fakeResolver{
		hosts:    map[string][]string{"real.wild.test": {"10.9.9.9"}, "wild-ip.wild.test": {"203.0.113.5"}},
		wildcard: []string{"203.0.113.5"}, wildZone: "wild.test",
	}
	res, err := Enumerate(context.Background(), "wild.test", Config{
		Resolver: r, Wordlist: []string{"real", "www", "mail", "wild-ip"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Name != "real.wild.test" {
		t.Fatalf("wildcard hits not filtered: %+v", res)
	}
}

func TestOZ008_PassiveSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("output") != "json" || req.URL.Query().Get("q") != "%.example.com" {
			http.Error(w, "bad query "+req.URL.RawQuery, 400)
			return
		}
		w.Write([]byte(crtFixture))
	}))
	defer srv.Close()
	src := &CrtSh{Client: netx.NewClient(core.Options{Timeout: 2 * time.Second}), BaseURL: srv.URL}
	r := &fakeResolver{hosts: map[string][]string{"dev.example.com": {"192.0.2.1"}, "www.example.com": {"192.0.2.2"}}}
	res, err := Enumerate(context.Background(), "example.com", Config{Resolver: r, SkipBrute: true, Sources: []Source{src}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 5 {
		t.Fatalf("%+v", res)
	}
	resolved := 0
	for _, x := range res {
		if len(x.Sources) != 1 || x.Sources[0] != "crt.sh" {
			t.Fatalf("%+v", x)
		}
		if x.Resolved {
			resolved++
		}
	}
	if resolved != 2 {
		t.Fatalf("resolved=%d", resolved)
	}
	// merge of brute + passive sources
	res, _ = Enumerate(context.Background(), "example.com", Config{Resolver: r, Wordlist: []string{"www"}, Sources: []Source{src}}, nil)
	for _, x := range res {
		if x.Name == "www.example.com" && strings.Join(x.Sources, ",") != "crt.sh,brute" {
			t.Fatalf("%+v", x)
		}
	}
	// HTTP failure is reported when nothing else was found
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }))
	defer bad.Close()
	_, err = Enumerate(context.Background(), "example.com", Config{Resolver: r, SkipBrute: true,
		Sources: []Source{&CrtSh{Client: netx.NewClient(core.Options{}), BaseURL: bad.URL}}}, nil)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatal(err)
	}
}

func TestOZ008_TakeoverFingerprints(t *testing.T) {
	yes := []string{"foo.github.io.", "x.s3.amazonaws.com", "app.HEROKUAPP.com", "a.azurewebsites.net", "bucket.s3-website-us-east-1.amazonaws.com", "shop.myshopify.com"}
	for _, c := range yes {
		if _, ok := TakeoverService(c); !ok {
			t.Errorf("%s should match", c)
		}
	}
	for _, c := range []string{"", "example.net", "github.io", "evilgithub.io.example.com"} {
		if s, ok := TakeoverService(c); ok {
			t.Errorf("%q matched %s", c, s)
		}
	}
	if len(takeoverFingerprints) < 25 {
		t.Fatal(len(takeoverFingerprints))
	}
}

func TestOZ008_Errors(t *testing.T) {
	if _, err := Enumerate(context.Background(), "", Config{Resolver: &fakeResolver{}}, nil); err == nil {
		t.Fatal()
	}
	if _, err := Enumerate(context.Background(), "a.com", Config{}, nil); err == nil {
		t.Fatal()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Enumerate(ctx, "a.com", Config{Resolver: &fakeResolver{}}, nil); err == nil {
		t.Fatal("canceled ctx must error")
	}
	// NewResolver builds with custom server
	if NewResolver("127.0.0.1", 0).R.Dial == nil {
		t.Fatal("custom dial expected")
	}
	if NewResolver("", 0).R.Dial != nil {
		t.Fatal("default must use system dial")
	}
}

func TestOZ008_RateLimit(t *testing.T) {
	r := &fakeResolver{}
	start := time.Now()
	// 2 wildcard probes + 4 words = 6 lookups at 4/s (burst 4) -> >= ~0.5s
	_, err := Enumerate(context.Background(), "a.com", Config{Resolver: r, Wordlist: []string{"a", "b", "c", "d"}, RateLimit: 4}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 400*time.Millisecond {
		t.Fatalf("not limited: %v", time.Since(start))
	}
}

func TestOZ008_Command(t *testing.T) {
	var so, se bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &so, &se
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()
	if code := cli.Main([]string{"vigil", "subdomain", "-d", "example.com"}); code != cli.ExitError {
		t.Fatalf("unscoped must fail: %d", code)
	}
	if code := cli.Main([]string{"vigil", "subdomain", "-authorized"}); code != cli.ExitError {
		t.Fatal("missing -d must fail")
	}
	dir := t.TempDir()
	sc := filepath.Join(dir, "scope.txt")
	os.WriteFile(sc, []byte("*.example.com\nexample.com\n"), 0o644)
	if code := cli.Main([]string{"vigil", "subdomain", "-d", "other.org", "-scope", sc}); code != cli.ExitError {
		t.Fatal("out of scope must fail")
	}
	// In-scope run with an empty wordlist and a dead local DNS server: no network leaves the host.
	wl := filepath.Join(dir, "wl.txt")
	os.WriteFile(wl, []byte("# empty\n"), 0o644)
	outf := filepath.Join(dir, "o.json")
	code := cli.Main([]string{"vigil", "subdomain", "-d", "example.com", "-scope", sc, "-w", wl, "-dns", "127.0.0.1:1", "-timeout", "300ms", "-o", outf, "-rl", "0"})
	if code != 0 {
		t.Fatalf("code %d %s", code, se.String())
	}
	b, err := os.ReadFile(outf)
	var doc map[string]any
	if err != nil || json.Unmarshal(b, &doc) != nil || doc["domain"] != "example.com" {
		t.Fatalf("%v %s", err, b)
	}
}
