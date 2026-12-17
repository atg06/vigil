package probe

// OZ-009

import (
	"bytes"
	"context"
	"encoding/json"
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

func client() *netx.Client {
	return netx.NewClient(core.Options{Timeout: 3 * time.Second})
}

func techMap(ts []Tech) map[string]Tech {
	m := map[string]Tech{}
	for _, t := range ts {
		m[t.Name] = t
	}
	return m
}

func TestOZ009_SignatureDatabase(t *testing.T) {
	ss, err := loadSigs()
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) < 60 || SignatureCount() != len(ss) {
		t.Fatalf("%d signatures", len(ss))
	}
	names := map[string]compiledSig{}
	for _, s := range ss {
		if s.Name == "" || s.Category == "" {
			t.Fatalf("incomplete signature %+v", s.rawSig)
		}
		if _, dup := names[s.Name]; dup {
			t.Fatalf("duplicate %s", s.Name)
		}
		if len(s.headers)+len(s.cookies)+len(s.meta)+len(s.body) == 0 {
			t.Fatalf("%s has no patterns", s.Name)
		}
		names[s.Name] = s
	}
	for _, s := range ss {
		for _, im := range s.Implies {
			if _, ok := names[im]; !ok {
				t.Fatalf("%s implies unknown %s", s.Name, im)
			}
		}
	}
	for _, must := range []string{"WordPress", "Drupal", "Joomla", "nginx", "Apache", "IIS", "Cloudflare", "React", "Next.js", "Vue.js",
		"Angular", "jQuery", "PHP", "ASP.NET", "Express", "Laravel", "Django", "Ruby on Rails", "Spring", "Apache Tomcat", "Jenkins", "GitLab", "Grafana", "Kibana"} {
		if _, ok := names[must]; !ok {
			t.Errorf("missing signature %s", must)
		}
	}
}

func resp(h map[string][]string, body string) *netx.Response {
	return &netx.Response{StatusCode: 200, Header: http.Header(h), Body: []byte(body)}
}

func TestOZ009_DetectTech(t *testing.T) {
	cases := []struct {
		name string
		r    *netx.Response
		want map[string]string // tech -> version ("*" = any)
	}{
		{"nginx+php", resp(map[string][]string{"Server": {"nginx/1.25.3"}, "X-Powered-By": {"PHP/8.2.1"}}, ""),
			map[string]string{"nginx": "1.25.3", "PHP": "8.2.1"}},
		{"apache version", resp(map[string][]string{"Server": {"Apache/2.4.58 (Ubuntu)"}}, ""),
			map[string]string{"Apache": "2.4.58", "Ubuntu": ""}},
		{"tomcat not apache", resp(map[string][]string{"Server": {"Apache-Coyote/1.1"}}, ""),
			map[string]string{"Apache Tomcat": "1.1", "Java": ""}},
		{"iis aspnet", resp(map[string][]string{"Server": {"Microsoft-IIS/10.0"}, "X-Aspnet-Version": {"4.0.30319"}, "X-Powered-By": {"ASP.NET"}}, ""),
			map[string]string{"IIS": "10.0", "ASP.NET": "4.0.30319", "Windows Server": ""}},
		{"cloudflare", resp(map[string][]string{"Server": {"cloudflare"}, "Cf-Ray": {"abc-FRA"}}, ""),
			map[string]string{"Cloudflare": ""}},
		{"wordpress meta", resp(nil, `<html><head><meta name="generator" content="WordPress 6.4.2" /><link href="/wp-content/themes/x/style.css"></head>`),
			map[string]string{"WordPress": "6.4.2", "PHP": "", "MySQL": ""}},
		{"meta reversed attrs", resp(nil, `<meta content='Drupal 10 (https://www.drupal.org)' name='generator'>`),
			map[string]string{"Drupal": "10"}},
		{"joomla", resp(nil, `<meta name="generator" content="Joomla! - Open Source Content Management" />`),
			map[string]string{"Joomla": ""}},
		{"jquery version", resp(nil, `<script src="/js/jquery-3.6.4.min.js"></script>`),
			map[string]string{"jQuery": "3.6.4"}},
		{"jquery cdn", resp(nil, `<script src="https://ajax.googleapis.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>`),
			map[string]string{"jQuery": "1.12.4"}},
		{"react", resp(nil, `<div id="root" data-reactroot=""></div>`), map[string]string{"React": ""}},
		{"next implies react", resp(map[string][]string{"X-Powered-By": {"Next.js"}}, `<script id="__NEXT_DATA__" type="application/json">{}</script>`),
			map[string]string{"Next.js": "", "React": "", "Node.js": ""}},
		{"vue", resp(nil, `<div data-v-7ba5bd90 class="a"></div>`), map[string]string{"Vue.js": ""}},
		{"angular", resp(nil, `<app-root ng-version="17.1.2"></app-root>`), map[string]string{"Angular": "17.1.2"}},
		{"express", resp(map[string][]string{"X-Powered-By": {"Express"}}, ""), map[string]string{"Express": "", "Node.js": ""}},
		{"laravel cookie", resp(map[string][]string{"Set-Cookie": {"laravel_session=abc; path=/; HttpOnly"}}, ""),
			map[string]string{"Laravel": "", "PHP": ""}},
		{"django", resp(map[string][]string{"Set-Cookie": {"csrftoken=zzz; Path=/"}}, `<input name="csrfmiddlewaretoken" value="q">`),
			map[string]string{"Django": "", "Python": ""}},
		{"rails", resp(map[string][]string{"X-Runtime": {"0.012345"}}, `<meta name="csrf-param" content="authenticity_token" />`),
			map[string]string{"Ruby on Rails": "", "Ruby": ""}},
		{"spring", resp(nil, `<h1>Whitelabel Error Page</h1>`), map[string]string{"Spring": "", "Java": ""}},
		{"jenkins", resp(map[string][]string{"X-Jenkins": {"2.426.1"}}, ""), map[string]string{"Jenkins": "2.426.1"}},
		{"gitlab", resp(map[string][]string{"Set-Cookie": {"_gitlab_session=1; path=/"}}, ""), map[string]string{"GitLab": ""}},
		{"grafana", resp(nil, `<script>window.grafanaBootData = {}</script>`), map[string]string{"Grafana": ""}},
		{"kibana", resp(map[string][]string{"Kbn-Name": {"kibana"}, "Kbn-Version": {"8.11.1"}}, ""), map[string]string{"Kibana": "8.11.1"}},
		{"incapsula regex cookie", resp(map[string][]string{"Set-Cookie": {"incap_ses_1234_567=abc; path=/"}}, ""), map[string]string{"Imperva Incapsula": ""}},
	}
	for _, c := range cases {
		got := techMap(DetectTech(c.r))
		for name, ver := range c.want {
			g, ok := got[name]
			if !ok {
				t.Errorf("%s: %s not detected (got %v)", c.name, name, keys(got))
				continue
			}
			if g.Version != ver {
				t.Errorf("%s: %s version %q want %q", c.name, name, g.Version, ver)
			}
			if g.Evidence == "" || g.Category == "" {
				t.Errorf("%s: %s lacks evidence/category", c.name, name)
			}
		}
	}
	// negatives
	if got := DetectTech(resp(map[string][]string{"Server": {"Apache-Coyote/1.1"}}, "")); techMap(got)["Apache"].Name != "" {
		t.Error("Apache false positive on Coyote")
	}
	if got := DetectTech(resp(nil, "<html><body>hello</body></html>")); len(got) != 0 {
		t.Errorf("false positives: %v", got)
	}
	if DetectTech(nil) != nil {
		t.Error("nil resp")
	}
	// implied tech is marked
	if g := techMap(DetectTech(resp(map[string][]string{"X-Powered-By": {"Express"}}, "")))["Node.js"]; g.Confidence != "implied" {
		t.Errorf("%+v", g)
	}
}

func keys(m map[string]Tech) []string {
	var o []string
	for k := range m {
		o = append(o, k)
	}
	return o
}

func TestOZ009_Normalize(t *testing.T) {
	u, err := NormalizeTargets("example.com")
	if err != nil || len(u) != 2 || u[0] != "https://example.com" || u[1] != "http://example.com" {
		t.Fatal(u, err)
	}
	if u, _ := NormalizeTargets("HTTP://x.org/a"); len(u) != 1 || !strings.HasPrefix(u[0], "HTTP://") && !strings.HasPrefix(u[0], "http://") {
		t.Fatal(u)
	}
	if u, _ := NormalizeTargets("127.0.0.1:8080"); len(u) != 2 {
		t.Fatal(u)
	}
	for _, bad := range []string{"", "  ", "ftp://x", "http://", "a b"} {
		if _, err := NormalizeTargets(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

const page = `<!DOCTYPE html><html><head>
<title>
   Acme &amp; Co   Intranet
</title>
<meta name="generator" content="WordPress 6.4.2">
<script src="/assets/jquery-3.7.1.min.js"></script></head><body>hi</body></html>`

func newSite() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "PHP/8.2.1")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "abc"})
		w.Write([]byte(page))
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/b", http.StatusMovedPermanently) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusFound) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	return httptest.NewServer(mux)
}

func TestOZ009_ProbeBasic(t *testing.T) {
	srv := newSite()
	defer srv.Close()
	r, err := Probe(context.Background(), srv.URL, client())
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != 200 || r.Title != "Acme & Co Intranet" || r.Server != "nginx/1.25.3" ||
		!strings.HasPrefix(r.ContentType, "text/html") || r.ContentLength != int64(len(page)) || len(r.Hash) != 16 || r.Scheme != "http" {
		t.Fatalf("%+v", r)
	}
	m := techMap(r.Tech)
	for k, v := range map[string]string{"nginx": "1.25.3", "PHP": "8.2.1", "WordPress": "6.4.2", "jQuery": "3.7.1"} {
		if m[k].Version != v {
			t.Errorf("%s: %+v", k, m[k])
		}
	}
	r2, _ := Probe(context.Background(), srv.URL, client())
	if r2.Hash != r.Hash {
		t.Fatal("hash must be stable")
	}
	f := r.Finding()
	if f.Module != "probe" || f.Severity != core.Info || f.ID == "" || f.Matched != r.FinalURL || f.Target != srv.URL ||
		f.Extracted["title"][0] != "Acme & Co Intranet" || len(f.Extracted["technologies"]) < 4 || !strings.HasPrefix(f.Evidence, "HTTP/1.1 200") {
		t.Fatalf("%+v", f)
	}
}

func TestOZ009_RedirectChain(t *testing.T) {
	srv := newSite()
	defer srv.Close()
	r, err := Probe(context.Background(), srv.URL+"/a", client())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Redirects) != 2 || r.Redirects[0].Status != 301 || r.Redirects[1].Status != 302 || r.FinalURL != srv.URL+"/" || r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if r.Redirects[0].URL != srv.URL+"/a" || r.Redirects[0].Location != "/b" {
		t.Fatalf("%+v", r.Redirects)
	}
	// redirect loop terminates at the hop limit with the 3xx response
	r, err = Probe(context.Background(), srv.URL+"/loop", client())
	if err != nil || len(r.Redirects) != maxHops || r.Status != 302 {
		t.Fatalf("%v %+v", err, r)
	}
	// client that follows redirects on its own still reports the chain end
	c := client()
	c.FollowRedirects = true
	r, err = Probe(context.Background(), srv.URL+"/a", c)
	if err != nil || r.FinalURL != srv.URL+"/" || len(r.Redirects) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestOZ009_SchemeFallback(t *testing.T) {
	plain := newSite()
	defer plain.Close()
	host := strings.TrimPrefix(plain.URL, "http://")
	r, err := Probe(context.Background(), host, client()) // https fails, http works
	if err != nil || r.Scheme != "http" || r.Status != 200 {
		t.Fatalf("%v %+v", err, r)
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Caddy")
		w.Write([]byte("<title>secure</title>"))
	}))
	defer tlsSrv.Close()
	r, err = Probe(context.Background(), strings.TrimPrefix(tlsSrv.URL, "https://"), client())
	if err != nil || r.Scheme != "https" || r.Title != "secure" || techMap(r.Tech)["Caddy"].Name == "" {
		t.Fatalf("%v %+v", err, r)
	}
	// dead host: error
	dead := httptest.NewServer(nil)
	addr := strings.TrimPrefix(dead.URL, "http://")
	dead.Close()
	if _, err := Probe(context.Background(), addr, client()); err == nil {
		t.Fatal("dead target must fail")
	}
	if _, err := Probe(context.Background(), "", client()); err == nil {
		t.Fatal("empty target must fail")
	}
}

func TestOZ009_ProbeAllAndCommand(t *testing.T) {
	srv := newSite()
	defer srv.Close()
	col := &core.Collector{}
	res, errs := ProbeAll(context.Background(), []string{srv.URL, srv.URL + "/a", "http://127.0.0.1:1"}, core.Options{Concurrency: 3, Timeout: time.Second}, col)
	if len(res) != 2 || len(errs) != 1 || len(col.Findings()) != 2 {
		t.Fatalf("%d %v %d", len(res), errs, len(col.Findings()))
	}

	var so, se bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &so, &se
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()
	if code := cli.Main([]string{"vigil", "probe", "-u", srv.URL}); code != cli.ExitError {
		t.Fatalf("unscoped must fail: %d", code)
	}
	if code := cli.Main([]string{"vigil", "probe", "-authorized"}); code != cli.ExitError {
		t.Fatal("missing target must fail")
	}
	outf := filepath.Join(t.TempDir(), "p.json")
	list := filepath.Join(t.TempDir(), "l.txt")
	os.WriteFile(list, []byte("# targets\n"+srv.URL+"/a\n"), 0o644)
	code := cli.Main([]string{"vigil", "probe", "-l", list, "-authorized", "-o", outf, "-rl", "0"})
	if code != 0 {
		t.Fatalf("code %d %s", code, se.String())
	}
	if !strings.Contains(so.String(), "Acme & Co Intranet") || !strings.Contains(so.String(), "WordPress 6.4.2") {
		t.Fatal(so.String())
	}
	b, _ := os.ReadFile(outf)
	var doc struct {
		Results  []Result       `json:"results"`
		Findings []core.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Results) != 1 || len(doc.Findings) != 1 || doc.Findings[0].Module != "probe" {
		t.Fatalf("%v %s", err, b)
	}
}
