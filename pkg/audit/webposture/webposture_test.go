package webposture

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

func client() *netx.Client {
	o := core.DefaultOptions()
	o.RateLimit = 0
	o.Timeout = 3 * time.Second
	return netx.NewClient(o)
}

func audit(t *testing.T, h http.Handler, tlsSrv bool) (*Report, []core.Finding) {
	t.Helper()
	var s *httptest.Server
	if tlsSrv {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	defer s.Close()
	col := &core.Collector{}
	rep, err := Audit(context.Background(), s.URL, client(), col)
	if err != nil {
		t.Fatal(err)
	}
	return rep, col.Findings()
}

func find(fs []core.Finding, id string) *core.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func hdrs(kv ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(kv); i += 2 {
			w.Header().Add(kv[i], kv[i+1])
		}
		w.Write([]byte("<html></html>"))
	})
}

func TestOZ011_BareServer(t *testing.T) {
	rep, fs := audit(t, hdrs(), true)
	for id, sev := range map[string]core.Severity{
		"posture-csp-missing": core.Medium, "posture-hsts-missing": core.Medium, "posture-clickjacking": core.Low,
		"posture-xcto": core.Low, "posture-referrer-policy": core.Low, "posture-permissions-policy": core.Info, "posture-coop": core.Info,
	} {
		f := find(fs, id)
		if f == nil || f.Severity != sev {
			t.Fatalf("%s: %+v", id, f)
		}
		if f.Remediation == "" || len(f.References) == 0 || f.Evidence == "" {
			t.Fatalf("%s lacks evidence/remediation/refs", id)
		}
	}
	if rep.Score >= 100 || rep.Score < 0 {
		t.Fatal(rep.Score)
	}
}

func TestOZ011_HardenedServer(t *testing.T) {
	rep, fs := audit(t, hdrs(
		"Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
		"Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload",
		"X-Content-Type-Options", "nosniff", "Referrer-Policy", "no-referrer", "Permissions-Policy", "camera=()",
		"Cross-Origin-Opener-Policy", "same-origin", "Cross-Origin-Resource-Policy", "same-origin", "Cross-Origin-Embedder-Policy", "require-corp",
	), true)
	for _, f := range fs {
		if f.Severity >= core.Low {
			t.Fatalf("unexpected %s", f.ID)
		}
	}
	if find(fs, "posture-hsts-includesubdomains") == nil || find(fs, "posture-hsts-preload") == nil {
		t.Fatal("hsts info")
	}
	if rep.Score != 100 {
		t.Fatal(rep.Score)
	}
}

func TestOZ011_CSPAnalysis(t *testing.T) {
	_, fs := audit(t, hdrs("Content-Security-Policy", "script-src 'unsafe-inline' 'unsafe-eval' *; img-src http://cdn.example; frame-ancestors *"), false)
	for _, id := range []string{"posture-csp-unsafe-inline", "posture-csp-unsafe-eval", "posture-csp-wildcard", "posture-csp-http-source",
		"posture-csp-object-src", "posture-csp-base-uri", "posture-csp-frame-ancestors-wildcard"} {
		if find(fs, id) == nil {
			t.Fatalf("missing %s", id)
		}
	}
	if find(fs, "posture-csp-missing") != nil {
		t.Fatal("csp present")
	}
	if find(fs, "posture-hsts-missing") != nil {
		t.Fatal("hsts must be skipped on http")
	}
}

func TestOZ011_HSTSShort(t *testing.T) {
	_, fs := audit(t, hdrs("Strict-Transport-Security", "max-age=300"), true)
	if f := find(fs, "posture-hsts-short"); f == nil || f.Severity != core.Low {
		t.Fatal("short hsts")
	}
}

func TestOZ011_InfoLeak(t *testing.T) {
	_, fs := audit(t, hdrs("Server", "Apache/2.4.41", "X-Powered-By", "PHP/7.4", "X-AspNet-Version", "4.0.30319"), false)
	for _, id := range []string{"posture-leak-server", "posture-leak-powered-by", "posture-leak-aspnet"} {
		if f := find(fs, id); f == nil || f.Severity != core.Low {
			t.Fatal(id)
		}
	}
	_, fs = audit(t, hdrs("Server", "nginx"), false)
	if find(fs, "posture-leak-server") != nil {
		t.Fatal("no version, no finding")
	}
}

func TestOZ011_Cookies(t *testing.T) {
	_, fs := audit(t, hdrs(
		"Set-Cookie", "sessionid=SECRETVALUE; Path=/",
		"Set-Cookie", "theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax",
		"Set-Cookie", "x=1; SameSite=None; HttpOnly",
	), true)
	if f := find(fs, "posture-cookie-httponly"); f == nil || f.Severity != core.Medium || strings.Contains(f.Evidence, "SECRETVALUE") {
		t.Fatalf("httponly/redaction %+v", f)
	}
	if find(fs, "posture-cookie-secure") == nil || find(fs, "posture-cookie-samesite") == nil || find(fs, "posture-cookie-samesite-none") == nil {
		t.Fatal("cookie flags")
	}
	n := 0
	for _, f := range fs {
		if strings.Contains(f.Name, "theme") {
			n++
		}
	}
	if n != 0 {
		t.Fatal("good cookie flagged")
	}
}

func TestOZ011_CORS(t *testing.T) {
	reflect := func(creds bool, nullToo bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			o := r.Header.Get("Origin")
			if o != "" && (o != "null" || nullToo) {
				w.Header().Set("Access-Control-Allow-Origin", o)
				if creds {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
		})
	}
	_, fs := audit(t, reflect(true, false), false)
	if f := find(fs, "posture-cors-reflect-credentials"); f == nil || f.Severity != core.High {
		t.Fatal("reflect+creds")
	}
	_, fs = audit(t, reflect(false, false), false)
	if f := find(fs, "posture-cors-reflect"); f == nil || f.Severity != core.Medium || find(fs, "posture-cors-null") != nil {
		t.Fatal("reflect")
	}
	_, fs = audit(t, reflect(false, true), false)
	if find(fs, "posture-cors-null") == nil {
		t.Fatal("null origin")
	}
	_, fs = audit(t, hdrs("Access-Control-Allow-Origin", "*", "Access-Control-Allow-Credentials", "true"), false)
	if find(fs, "posture-cors-wildcard-credentials") == nil {
		t.Fatal("wildcard creds")
	}
	_, fs = audit(t, hdrs("Access-Control-Allow-Origin", "https://trusted.example"), false)
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "posture-cors") {
			t.Fatal("static origin is fine")
		}
	}
}

func TestOZ011_HTTPNoRedirectAndForms(t *testing.T) {
	_, fs := audit(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<form method="post" action="http://evil.example/login"><input></form><form action="/ok"></form>`))
	}), false)
	if find(fs, "posture-no-https-redirect") == nil {
		t.Fatal("no redirect")
	}
	f := find(fs, "posture-form-insecure-action")
	if f == nil || !strings.Contains(f.Evidence, "evil.example") {
		t.Fatal("form")
	}
	// redirecting to https cross-host: no finding
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://secure.example/", 301)
	}))
	defer s.Close()
	col := &core.Collector{}
	if _, err := Audit(context.Background(), s.URL, client(), col); err != nil {
		t.Fatal(err)
	}
	if find(col.Findings(), "posture-no-https-redirect") != nil {
		t.Fatal("redirect exists")
	}
}

func TestOZ011_ScoreAndErrors(t *testing.T) {
	if Score(nil) != 100 {
		t.Fatal()
	}
	if Score([]core.Finding{{Severity: core.High}, {Severity: core.Medium}, {Severity: core.Low}}) != 69 {
		t.Fatal()
	}
	many := make([]core.Finding, 10)
	for i := range many {
		many[i].Severity = core.High
	}
	if Score(many) != 0 {
		t.Fatal()
	}
	if _, err := Audit(context.Background(), "ftp://x", nil, nil); err == nil {
		t.Fatal("bad scheme")
	}
}

func TestOZ011_CommandScopeGuardAndJSON(t *testing.T) {
	s := httptest.NewServer(hdrs())
	defer s.Close()
	var out, errb bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &out, &errb
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()
	if code := run([]string{"-u", s.URL, "-silent"}); code != cli.ExitError {
		t.Fatalf("no scope must be refused, got %d", code)
	}
	o := t.TempDir() + "/r.json"
	code := run([]string{"-u", s.URL, "-authorized", "-silent", "-fail-on", "none", "-o", o})
	if code != cli.ExitClean {
		t.Fatalf("code %d %s", code, errb.String())
	}
	b, err := os.ReadFile(o)
	if err != nil || !strings.Contains(string(b), "posture-csp-missing") {
		t.Fatal("json output")
	}
	if !strings.Contains(out.String(), "posture-csp-missing") {
		t.Fatal("terminal output")
	}
}
