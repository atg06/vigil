package templates

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
)

// OZ-004 OZ-017: CLI end-to-end.

func runCLI(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	var so, se bytes.Buffer
	oo, oe := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &so, &se
	defer func() { cli.Stdout, cli.Stderr = oo, oe }()
	t.Setenv("NO_COLOR", "1")
	code = cli.Main(append([]string{"vigil"}, args...))
	return code, so.String(), se.String()
}

func writeTpl(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOZ004_CLITemplates(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "hello Admin Console v1.2.3")
	}))
	defer srv.Close()
	dir := t.TempDir()
	writeTpl(t, dir, "hi.yaml", `id: cli-high
info: {name: CLI High, author: t, severity: high, tags: web}
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        name: console
        words: [Admin Console]
    extractors:
      - type: regex
        name: ver
        regex: ["v([0-9.]+)"]
        group: 1
`)
	writeTpl(t, dir, "lo.yaml", `id: cli-low
info: {name: CLI Low, author: t, severity: low, tags: misc}
http:
  - path: ["{{BaseURL}}/other"]
    matchers:
      - type: status
        status: [200]
`)
	writeTpl(t, dir, "intr.yaml", `id: cli-intrusive
info: {name: Intrusive, author: t, severity: medium, tags: "intrusive"}
http:
  - path: ["{{BaseURL}}/intr"]
    matchers:
      - type: status
        status: [200]
`)

	// scope guard: neither --scope nor --authorized -> refused, nothing sent
	code, _, errOut := runCLI(t, "templates", "-t", dir, "-u", srv.URL, "-silent")
	if code != cli.ExitError || hits.Load() != 0 || !strings.Contains(errOut, "scope") {
		t.Fatalf("guard: code=%d hits=%d err=%q", code, hits.Load(), errOut)
	}
	// out-of-scope target with a scope file
	scopeFile := writeTpl(t, dir, "scope.txt", "example.org\n")
	code, _, _ = runCLI(t, "templates", "-t", dir, "-u", srv.URL, "-scope", scopeFile, "-silent")
	if code != cli.ExitError || hits.Load() != 0 {
		t.Fatalf("out of scope: code=%d hits=%d", code, hits.Load())
	}
	// in-scope via file, jsonl output, fail-on high -> exit 1
	scopeOK := writeTpl(t, dir, "scope-ok.txt", "127.0.0.1\n")
	outFile := filepath.Join(t.TempDir(), "out", "r.jsonl")
	code, out, errOut := runCLI(t, "templates", "-t", dir, "-u", srv.URL, "-scope", scopeOK, "-o", outFile, "-stats")
	if code != cli.ExitFindings {
		t.Fatalf("exit = %d\nstdout=%s\nstderr=%s", code, out, errOut)
	}
	if !strings.Contains(out, "[cli-high:console] [http] [high] "+srv.URL+"/ [\"1.2.3\"]") || !strings.Contains(out, "[cli-low] [http] [low]") {
		t.Errorf("stdout lines:\n%s", out)
	}
	if strings.Contains(out, "cli-intrusive") || strings.Contains(out, "\x1b[") {
		t.Errorf("intrusive/colour leak:\n%s", out)
	}
	if !strings.Contains(errOut, "intrusive skipped: 1") || !strings.Contains(errOut, "stats:") {
		t.Errorf("stderr:\n%s", errOut)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("jsonl lines = %d: %s", len(lines), b)
	}
	var f core.Finding
	if err := json.Unmarshal([]byte(lines[0]), &f); err != nil || f.ID != "cli-high" || f.Severity != core.High {
		t.Errorf("first record: %v %+v", err, f)
	}

	// filters + json array + include-intrusive + lang
	jsonOut := filepath.Join(t.TempDir(), "r.json")
	code, out, _ = runCLI(t, "templates", "-t", dir, "-u", srv.URL, "-authorized", "-silent", "-severity", "medium,low", "-include-intrusive", "-o", jsonOut, "-format", "json", "-fail-on", "critical")
	if code != cli.ExitClean || strings.Contains(out, "cli-high") || !strings.Contains(out, "cli-intrusive") {
		t.Errorf("filters: code=%d\n%s", code, out)
	}
	var arr []core.Finding
	b, _ = os.ReadFile(jsonOut)
	if err := json.Unmarshal(b, &arr); err != nil || len(arr) != 2 {
		t.Errorf("json array: %v %d", err, len(arr))
	}
	code, out, _ = runCLI(t, "templates", "-t", dir, "-u", srv.URL, "-authorized", "-silent", "-tags", "web", "-etags", "misc", "-id", "cli-high,cli-low")
	if code != cli.ExitFindings || !strings.Contains(out, "cli-high") || strings.Contains(out, "cli-low") {
		t.Errorf("tags/id: code=%d\n%s", code, out)
	}
	// -l target list file, with comments and blanks; Turkish messages
	list := writeTpl(t, dir, "targets.txt", "# targets\n\n"+srv.URL+"\n")
	code, _, errOut = runCLI(t, "templates", "-t", dir, "-l", list, "-authorized", "-lang", "tr", "-id", "cli-low")
	if code != cli.ExitClean || !strings.Contains(errOut, "şablon") {
		t.Errorf("-l/-lang: code=%d\n%s", code, errOut)
	}
	// errors: missing target, bad format, bad severity, bad template dir
	for _, args := range [][]string{
		{"templates", "-t", dir, "-authorized"},
		{"templates", "-t", dir, "-u", srv.URL, "-authorized", "-format", "bogus"},
		{"templates", "-t", dir, "-u", srv.URL, "-authorized", "-severity", "bogus"},
		{"templates", "-t", filepath.Join(dir, "nope"), "-u", srv.URL, "-authorized"},
		{"templates", "-u", srv.URL, "-authorized", "-t", dir, "-id", "no-such-template"},
	} {
		if code, _, _ := runCLI(t, args...); code != cli.ExitError {
			t.Errorf("%v: code %d, want 2", args, code)
		}
	}
	t.Chdir(t.TempDir())
	if code, _, _ := runCLI(t, "templates", "-u", srv.URL, "-authorized"); code != cli.ExitError {
		t.Errorf("no -t and no ./templates: %d", code)
	}
}

func TestOZ017_CLIValidate(t *testing.T) {
	dir := t.TempDir()
	writeTpl(t, dir, "ok.yaml", "id: ok-one\ninfo: {name: Ok, author: t, severity: info, description: d}\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n")
	code, out, _ := runCLI(t, "validate", "-t", dir)
	if code != cli.ExitClean || !strings.Contains(out, "no issues") {
		t.Errorf("clean: %d %q", code, out)
	}
	writeTpl(t, dir, "warn.yaml", "id: warn-one\ninfo: {name: W, author: t, severity: info}\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n")
	code, out, _ = runCLI(t, "validate", "-t", dir)
	if code != cli.ExitClean || !strings.Contains(out, "warning") || !strings.Contains(out, "description") {
		t.Errorf("warnings only: %d %q", code, out)
	}
	if code, _, _ = runCLI(t, "validate", "-strict", dir); code != cli.ExitFindings {
		t.Errorf("strict: %d", code)
	}
	code, out, _ = runCLI(t, "validate", "-t", "testdata/bad")
	if code != cli.ExitFindings || !strings.Contains(out, "missing-fields.yaml:") || !strings.Contains(out, "error") {
		t.Errorf("bad: %d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "validate", "-json", "testdata/bad")
	var issues []map[string]any
	if code != cli.ExitFindings || json.Unmarshal([]byte(out), &issues) != nil || len(issues) == 0 {
		t.Errorf("json: %d %v", code, out)
	}
	if code, _, _ = runCLI(t, "validate"); code != cli.ExitError {
		t.Errorf("no path: %d", code)
	}
}
