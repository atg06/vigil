package workflow

// OZ-016: end-to-end tests of the scan pipeline (httptest only, fake data).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/report"
	"github.com/atg06/vigil/pkg/scope"
	"github.com/atg06/vigil/pkg/templates"
	"github.com/atg06/vigil/pkg/templates/lint"
	templatesfs "github.com/atg06/vigil/templates"
)

const tplDir = "../../templates"

// vulnApp is a deliberately vulnerable fake application.
func vulnApp() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://example.invalid/fake.git\n")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_PASSWORD=fake-not-a-real-password-123\nAPP_KEY=base64:ZmFrZWZha2VmYWtlZmFrZWZha2U=\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("X-Powered-By", "PHP/7.2.1")
		w.Header().Set("Server", "Apache/2.4.29 (Ubuntu)")
		w.Header().Set("Content-Type", "text/html")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "fake"})
		fmt.Fprint(w, "<html><head><title>Fake Shop</title></head><body>hello</body></html>")
	})
	return httptest.NewServer(mux)
}

// cleanApp sets every hardening header and exposes nothing.
func cleanApp() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=()")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Content-Type", "text/html")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		fmt.Fprint(w, "<html><head><title>Clean</title></head><body>ok</body></html>")
	}))
}

func baseCfg() Config {
	return Config{
		Ports:         "22",
		TemplatePaths: []string{tplDir},
		Opts:          core.Options{Concurrency: 8, RateLimit: 0, Timeout: 5 * time.Second},
		Guard:         func(string) error { return nil },
	}
}

func idsOf(fs []core.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func hasPrefix(fs []core.Finding, prefix string) bool {
	for _, f := range fs {
		if strings.HasPrefix(f.ID, prefix) {
			return true
		}
	}
	return false
}

func TestOZ016_VulnerableAppFindings(t *testing.T) {
	srv := vulnApp()
	defer srv.Close()
	var mu sync.Mutex
	live := 0
	res, err := Run(context.Background(), srv.URL, baseCfg(), core.FuncSink(func(core.Finding) { mu.Lock(); live++; mu.Unlock() }))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("grade=%s score=%d findings=%d errors=%v stats=%v ids=%v", res.Meta.Grade, res.Meta.Score, len(res.Findings), res.Errors, res.Meta.Stats, idsOf(res.Findings))
	got := idsOf(res.Findings)
	for _, want := range []string{"exposed-git-config", "exposed-env-file", "header-missing-csp", "misconfig-cors-reflected-origin", "posture-cors-reflect-credentials", "tech-php-version", "port-open", "http-probe"} {
		found := false
		for _, id := range got {
			found = found || id == want
		}
		if !found {
			t.Errorf("missing finding %q in %v", want, got)
		}
	}
	for _, id := range got {
		if strings.HasPrefix(id, "dns-") {
			t.Errorf("dns template ran against an IP literal: %s", id)
		}
	}
	if g := res.Meta.Grade; g != "F" && g != "E" && g != "D" {
		t.Errorf("grade too high: %s (%d)", res.Meta.Grade, res.Meta.Score)
	}
	if want, g := res.Meta.Grade, func() string { _, g := report.Grade(res.Findings); return g }(); want != g {
		t.Errorf("meta grade %s != report.Grade %s", want, g)
	}
	mu.Lock()
	defer mu.Unlock()
	if live != len(res.Findings) {
		t.Errorf("live sink got %d findings, result has %d (dedup)", live, len(res.Findings))
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if seen[f.Fingerprint()] {
			t.Errorf("duplicate finding %s", f.ID)
		}
		seen[f.Fingerprint()] = true
	}
	if res.Meta.Stats["templates"] == 0 || res.Meta.Stats["posture"] == 0 {
		t.Errorf("stats: %v", res.Meta.Stats)
	}
}

func TestOZ016_CleanAppHighGrade(t *testing.T) {
	srv := cleanApp()
	defer srv.Close()
	cfg := baseCfg()
	cfg.Modules = []string{ModProbe, ModPosture, ModTemplates}
	res, err := Run(context.Background(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("grade=%s score=%d ids=%v errors=%v", res.Meta.Grade, res.Meta.Score, idsOf(res.Findings), res.Errors)
	if res.Meta.Grade != "A" && res.Meta.Grade != "B" {
		t.Errorf("clean app grade %s (%d): %v", res.Meta.Grade, res.Meta.Score, idsOf(res.Findings))
	}
}

func TestOZ016_ModuleSelectionAndErrorsDoNotStopScan(t *testing.T) {
	srv := vulnApp()
	defer srv.Close()
	cfg := baseCfg()
	cfg.Modules = []string{ModProbe, ModPosture}
	res, err := Run(context.Background(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Module == "template" || f.Module == "ports" {
			t.Fatalf("unselected module ran: %s", f.ID)
		}
	}
	// a failing module (bad port spec + empty template dir) is recorded, the rest still works
	cfg = baseCfg()
	cfg.Ports = "not-a-port"
	cfg.TemplatePaths = []string{t.TempDir()}
	res, err = Run(context.Background(), srv.URL, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	mods := map[string]bool{}
	for _, e := range res.Errors {
		mods[e.Module] = true
	}
	if !mods[ModPorts] || !mods[ModTemplates] {
		t.Errorf("errors: %v", res.Errors)
	}
	if !hasPrefix(res.Findings, "posture-") {
		t.Errorf("posture must still run: %v", idsOf(res.Findings))
	}
	if _, err := ParseModules("probe,bogus"); err == nil {
		t.Error("bogus module accepted")
	}
	if m, _ := ParseModules("templates,probe"); strings.Join(m, ",") != "probe,templates" {
		t.Errorf("order: %v", m)
	}
}

func TestOZ016_GuardRefusesBeforeAnyRequest(t *testing.T) {
	cfg := baseCfg()
	cfg.Guard = func(string) error { return fmt.Errorf("out of scope") }
	if res, err := Run(context.Background(), "http://example.com", cfg, nil); err == nil || res != nil {
		t.Fatalf("want guard error, got %v %v", res, err)
	}
}

func TestOZ016_LoadTemplatesFallbackOrder(t *testing.T) {
	t.Chdir(t.TempDir()) // no ./templates here
	t.Setenv("VIGIL_TEMPLATES", "")
	r, src := LoadTemplates(nil, templates.Filter{}, nil)
	if src != "embedded" || len(r.Templates) < 100 {
		t.Fatalf("embedded fallback: %s %d", src, len(r.Templates))
	}
	one := t.TempDir()
	os.WriteFile(filepath.Join(one, "x.yaml"), []byte("id: only-one\ninfo:\n  name: n\n  author: a\n  severity: low\n  description: d\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: word\n        words: [x]\n"), 0o644)
	t.Setenv("VIGIL_TEMPLATES", one)
	r, src = LoadTemplates(nil, templates.Filter{}, nil)
	if src != one || len(r.Templates) != 1 {
		t.Fatalf("env: %s %d", src, len(r.Templates))
	}
	t.Setenv("VIGIL_TEMPLATES", "")
	if err := os.Mkdir("templates", 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join("templates", "y.yaml"), mustRead(t, filepath.Join(one, "x.yaml")), 0o644)
	r, src = LoadTemplates(nil, templates.Filter{}, nil)
	if src != "templates" || len(r.Templates) != 1 {
		t.Fatalf("cwd: %s %d", src, len(r.Templates))
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// OZ-016: the whole library loads from the embedded FS and lints clean.
func TestOZ016_EmbeddedLibrary(t *testing.T) {
	r := templates.LoadFS(templatesfs.FS, templates.Filter{IncludeIntrusive: true})
	if len(r.Errors) != 0 {
		t.Fatalf("load errors: %v", r.Errors)
	}
	if len(r.Templates) != 105 || r.Files != 105 {
		t.Fatalf("embedded templates = %d (files %d), want 105", len(r.Templates), r.Files)
	}
	errs, _ := lint.Count(lint.Validate(tplDir))
	if errs != 0 {
		t.Fatalf("lint errors: %d", errs)
	}
	// the on-disk library and the embedded one are the same set
	disk := templates.Load([]string{tplDir}, templates.Filter{IncludeIntrusive: true})
	if len(disk.Templates) != len(r.Templates) {
		t.Fatalf("disk %d vs embedded %d", len(disk.Templates), len(r.Templates))
	}
}

// ---- compiled binary e2e ----

func buildBinary(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "js" {
		t.Skip()
	}
	name := "vigil"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/vigil")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func runBin(t *testing.T, bin, dir string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "VIGIL_TEMPLATES=")
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, so.String(), se.String()
}

func TestOZ016_BinaryE2E(t *testing.T) {
	bin := buildBinary(t)
	srv := vulnApp()
	defer srv.Close()
	work := t.TempDir() // no ./templates here: proves the embedded library is used ("single binary")

	// help lists every command
	code, out, _ := runBin(t, bin, work, "help")
	for _, c := range []string{"scan", "templates", "probe", "ports", "subdomain", "tls", "posture", "secrets", "deps", "validate", "version"} {
		if !strings.Contains(out, "  "+c+" ") {
			t.Errorf("help misses %q", c)
		}
	}
	if code != 0 {
		t.Errorf("help exit %d", code)
	}

	// scan -> html
	html := filepath.Join(work, "out.html")
	code, _, se := runBin(t, bin, work, "scan", "-u", srv.URL, "--authorized", "-ports", "22", "-o", html, "-silent")
	if code != cli.ExitFindings {
		t.Fatalf("scan exit %d (want 1)\n%s", code, se)
	}
	b := mustRead(t, html)
	if !bytes.Contains(b, []byte("<html")) || !bytes.Contains(b, []byte("</html>")) || !bytes.Contains(b, []byte("exposed")) {
		t.Errorf("html report looks wrong (%d bytes)", len(b))
	}

	// scan -> sarif
	sarif := filepath.Join(work, "out.sarif")
	if code, _, se = runBin(t, bin, work, "scan", "-u", srv.URL, "--authorized", "-ports", "22", "-o", sarif, "-silent"); code != cli.ExitFindings {
		t.Fatalf("sarif exit %d\n%s", code, se)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool    struct{ Driver struct{ Name string } } `json:"tool"`
			Results []json.RawMessage                      `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(mustRead(t, sarif), &doc); err != nil || doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) < 3 {
		t.Fatalf("sarif invalid: %v %+v", err, doc)
	}
	t.Logf("binary e2e: sarif results=%d", len(doc.Runs[0].Results))

	// scan -> json via extension, terminal summary without -o
	js := filepath.Join(work, "out.json")
	runBin(t, bin, work, "scan", "-u", srv.URL, "--authorized", "-ports", "22", "-o", js, "-silent")
	var jd struct {
		Meta     report.Meta    `json:"meta"`
		Findings []core.Finding `json:"findings"`
	}
	if err := json.Unmarshal(mustRead(t, js), &jd); err != nil || jd.Meta.Grade == "" || len(jd.Findings) == 0 {
		t.Fatalf("json: %v", err)
	}
	t.Logf("binary e2e: findings=%d grade=%s score=%d", len(jd.Findings), jd.Meta.Grade, jd.Meta.Score)
	_, out, _ = runBin(t, bin, work, "scan", "-u", srv.URL, "--authorized", "-ports", "22")
	if !strings.Contains(out, "Grade") || !strings.Contains(out, "MODULE") || !strings.Contains(out, "[exposed") && !strings.Contains(out, "git") {
		t.Errorf("terminal output:\n%s", out)
	}

	// scope refusal: no --scope / --authorized -> exit 2 and a scope error, nothing sent
	code, _, se = runBin(t, bin, work, "scan", "-u", "http://example.com")
	if code != cli.ExitError || !strings.Contains(strings.ToLower(se), "scope") {
		t.Errorf("scope refusal: code=%d stderr=%q", code, se)
	}

	// templates subcommand with the real library on disk
	tj := filepath.Join(work, "t.json")
	code, out, se = runBin(t, bin, work, "templates", "-t", tplDir2(t), "-u", srv.URL, "--authorized", "-o", tj, "-format", "json", "-silent")
	if code != cli.ExitFindings {
		t.Fatalf("templates exit %d\n%s\n%s", code, out, se)
	}
	var tjd []core.Finding
	if err := json.Unmarshal(mustRead(t, tj), &tjd); err != nil || len(tjd) == 0 {
		t.Fatalf("templates findings: %v", err)
	}
	t.Logf("binary e2e: templates findings=%d", len(tjd))
	ts := filepath.Join(work, "t.sarif")
	if code, _, se = runBin(t, bin, work, "templates", "-t", tplDir2(t), "-u", srv.URL, "--authorized", "-o", ts, "-format", "sarif", "-silent"); code != cli.ExitFindings || !strings.Contains(string(mustRead(t, ts)), `"2.1.0"`) {
		t.Fatalf("templates sarif: %d %s", code, se)
	}
	// unified formats work on the other commands too
	md := filepath.Join(work, "p.md")
	if code, _, se = runBin(t, bin, work, "posture", "-u", srv.URL, "--authorized", "-o", md, "-fail-on", "none", "-silent"); code != 0 {
		t.Fatalf("posture md exit %d %s", code, se)
	}
	if !strings.Contains(string(mustRead(t, md)), "#") {
		t.Error("markdown output")
	}
	code, out, _ = runBin(t, bin, work, "probe", "-u", srv.URL, "--authorized", "-format", "jsonl", "-fail-on", "none")
	if code != 0 || !strings.Contains(out, `"module":"probe"`) {
		t.Errorf("probe jsonl stdout: %d %q", code, out)
	}
}

func tplDir2(t *testing.T) string {
	abs, err := filepath.Abs(tplDir)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// OZ-002/OZ-016: an in-scope target redirecting to an out-of-scope host must never cause a request to that host.
func TestOZ016_ScanNeverFollowsRedirectOutOfScope(t *testing.T) {
	var mu sync.Mutex
	outHits := 0
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		outHits++
		mu.Unlock()
	}))
	defer outside.Close()
	outURL := strings.Replace(outside.URL, "127.0.0.1", "localhost", 1) // different host name, same listener
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outURL+r.URL.Path, http.StatusFound)
	}))
	defer inside.Close()

	cfg := baseCfg()
	g := scopeGuard("127.0.0.1")
	cfg.Guard = g
	cfg.Modules = []string{ModProbe, ModPosture, ModTemplates}
	res, err := Run(context.Background(), inside.URL, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if outHits != 0 {
		t.Fatalf("out-of-scope host received %d requests", outHits)
	}
	if strings.Contains(res.BaseURL, "localhost") {
		t.Fatalf("base URL moved out of scope: %s", res.BaseURL)
	}
}

func scopeGuard(lines ...string) func(string) error {
	return scope.Guard{Scope: scope.Parse(lines)}.Check
}
