package report

// OZ-014 tests.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

func sample() []core.Finding {
	return []core.Finding{
		{ID: "low-1", Name: "Low thing", Module: "posture", Severity: core.Low, Target: "https://x.test", Matched: "https://x.test/", Description: "d", Timestamp: time.Unix(1, 0).UTC()},
		{ID: "aws-key", Name: "AWS key", Module: "secrets", Severity: core.Critical, Target: "/src", Matched: "config/app.env:12",
			Description: "Leaked key", Remediation: "Rotate it", Evidence: "KEY=<script>alert(1)</script>", Tags: []string{"secret", "aws"},
			References: []string{"https://docs.aws.amazon.com/x", "https://example.org/y"}, Extracted: map[string][]string{"k": {"a", "b"}}},
		{ID: "open-port", Name: "Open port", Module: "ports", Severity: core.Info, Target: "h", Matched: "h:22"},
		{ID: "hsts", Name: "No HSTS", Module: "posture", Severity: core.Medium, Target: "https://x.test", Matched: "https://x.test/"},
		{ID: "exp", Name: "Exposed .git", Module: "template", Severity: core.High, Target: "https://x.test", Matched: "https://x.test/.git/config", Evidence: "```\nx"},
	}
}

func meta() Meta {
	s := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return Meta{Tool: "vigil", Version: "0.1.0", Target: "https://x.test", Started: s, Finished: s.Add(3 * time.Second), Stats: map[string]int{"requests": 7}}
}

func render(t *testing.T, format string, m Meta) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, format, sample(), m); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestOZ014_JSONRoundTrip(t *testing.T) {
	out := render(t, "json", meta())
	var doc struct {
		Meta     Meta           `json:"meta"`
		Findings []core.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 5 || doc.Findings[0].Severity != core.Critical || doc.Meta.Grade == "" || doc.Meta.Target != "https://x.test" {
		t.Fatalf("%+v", doc.Meta)
	}
	if doc.Findings[0].Evidence != "KEY=<script>alert(1)</script>" {
		t.Fatal("evidence lost")
	}
}

func TestOZ014_JSONLLines(t *testing.T) {
	out := strings.TrimSpace(render(t, "jsonl", meta()))
	lines := strings.Split(out, "\n")
	if len(lines) != 5 {
		t.Fatal(len(lines))
	}
	for _, l := range lines {
		var f core.Finding
		if err := json.Unmarshal([]byte(l), &f); err != nil || f.ID == "" {
			t.Fatal(err, l)
		}
	}
}

func TestOZ014_SARIF(t *testing.T) {
	out := render(t, "sarif", meta())
	var d map[string]any
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	if d["version"] != "2.1.0" || !strings.Contains(d["$schema"].(string), "sarif") {
		t.Fatal(d["version"])
	}
	run := d["runs"].([]any)[0].(map[string]any)
	drv := run["tool"].(map[string]any)["driver"].(map[string]any)
	if drv["name"] != "vigil" || drv["informationUri"] != "https://github.com/atg06/vigil" {
		t.Fatal(drv)
	}
	rules := drv["rules"].([]any)
	if len(rules) != 5 {
		t.Fatal(len(rules))
	}
	r0 := rules[0].(map[string]any)
	for _, k := range []string{"id", "name", "shortDescription", "fullDescription", "helpUri", "properties", "defaultConfiguration"} {
		if _, ok := r0[k]; !ok {
			t.Fatalf("rule missing %s", k)
		}
	}
	if r0["helpUri"] != "https://docs.aws.amazon.com/x" {
		t.Fatal(r0["helpUri"])
	}
	levels := map[string]string{"aws-key": "error", "exp": "error", "hsts": "warning", "low-1": "note", "open-port": "note"}
	sec := map[string]string{"aws-key": "9.5", "exp": "8.0", "hsts": "5.5", "low-1": "3.0", "open-port": "0.0"}
	for _, r := range run["results"].([]any) {
		res := r.(map[string]any)
		id := res["ruleId"].(string)
		if res["level"] != levels[id] {
			t.Fatalf("%s level %v", id, res["level"])
		}
		if res["properties"].(map[string]any)["security-severity"] != sec[id] {
			t.Fatalf("%s sec", id)
		}
		phys := res["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
		uri := phys["artifactLocation"].(map[string]any)["uri"]
		switch id {
		case "aws-key":
			if uri != "config/app.env" || phys["region"].(map[string]any)["startLine"].(float64) != 12 {
				t.Fatal(phys)
			}
		case "exp":
			if uri != "https://x.test/.git/config" || phys["region"] != nil {
				t.Fatal(phys)
			}
		case "open-port":
			if uri != "h:22" || phys["region"] != nil {
				t.Fatal(phys)
			}
		}
	}
}

func TestOZ014_Markdown(t *testing.T) {
	out := render(t, "md", meta())
	for _, want := range []string{"# vigil", "| Critical | 1 |", "| **Total** | **5** |", "## Secrets (1)", "### [CRITICAL] AWS key", "**Remediation:** Rotate it", "KEY=<script>"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q\n%s", want, out)
		}
	}
	if !strings.Contains(out, "````\n```\nx\n````") {
		t.Fatalf("fence not widened:\n%s", out)
	}
}

func TestOZ014_HTMLEscapeAndOffline(t *testing.T) {
	out := render(t, "html", meta())
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatal("XSS: evidence not escaped")
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("escaped evidence missing")
	}
	if n := strings.Count(out, "<script"); n != 1 {
		t.Fatalf("script tags: %d", n)
	}
	for _, bad := range []string{`src="http`, `src='http`, `href="http://fonts`, "@import", "url(http", "<link"} {
		if strings.Contains(out, bad) {
			t.Fatalf("external resource: %s", bad)
		}
	}
	for _, want := range []string{"<details", `rel="noopener noreferrer"`, "<svg", "AWS key", "Security Report", `class="grade"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s", want)
		}
	}
	if !regexp.MustCompile(`<style>[^<]+</style>`).MatchString(out) {
		t.Fatal("no inline style")
	}
}

func TestOZ014_HTMLUnsafeRefAndTurkish(t *testing.T) {
	fs := []core.Finding{{ID: "x", Name: "N", Module: "tls", Severity: core.High, Matched: "h:443", References: []string{"javascript:alert(1)", "https://ok.example/"}}}
	var b bytes.Buffer
	m := meta()
	m.Lang = "tr"
	if err := Write(&b, "html", fs, m); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "javascript:") {
		t.Fatal("unsafe ref rendered")
	}
	for _, want := range []string{`lang="tr"`, "Güvenlik Raporu", "Yüksek", "TLS denetimi", "Önem dağılımı", "Tümü"} {
		if !strings.Contains(out, want) {
			t.Fatalf("tr missing %q", want)
		}
	}
	md := render(t, "md", m)
	if !strings.Contains(md, "Güvenlik Raporu") || !strings.Contains(md, "Çözüm önerisi") {
		t.Fatal("tr md")
	}
}

func TestOZ014_HTMLEmpty(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, "html", nil, Meta{Target: "t"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "No findings") || !strings.Contains(b.String(), ">A<") {
		t.Fatal("empty html")
	}
}

func TestOZ014_TableColorAndLive(t *testing.T) {
	m := meta()
	m.Color = true
	t.Setenv("NO_COLOR", "")
	out := render(t, "table", m)
	if !strings.Contains(out, "\x1b[") || !strings.Contains(out, "█") || !strings.Contains(out, "[aws-key]") {
		t.Fatal(out)
	}
	t.Setenv("NO_COLOR", "1")
	out = render(t, "table", m)
	if strings.Contains(out, "\x1b[") {
		t.Fatal("NO_COLOR ignored")
	}
	t.Setenv("NO_COLOR", "")
	var b bytes.Buffer
	PrintLive(&b, sample()[1], false)
	if b.String() != "[aws-key] [secrets] [critical] config/app.env:12 [AWS key] [k=a,b]\n" {
		t.Fatalf("%q", b.String())
	}
	b.Reset()
	PrintLive(&b, sample()[1], true)
	if !strings.Contains(b.String(), "\x1b[1;38;5;199mcritical") {
		t.Fatal("critical color")
	}
}

func TestOZ014_GradeBoundaries(t *testing.T) {
	mk := func(s core.Severity, n int, id string) []core.Finding {
		var fs []core.Finding
		for i := 0; i < n; i++ {
			fs = append(fs, core.Finding{ID: id + string(rune('a'+i)), Severity: s})
		}
		return fs
	}
	cases := []struct {
		fs    []core.Finding
		score int
		grade string
	}{
		{nil, 100, "A"},
		{mk(core.Low, 10, "l"), 90, "A"},
		{mk(core.Low, 11, "l"), 89, "B"},
		{mk(core.Low, 20, "l"), 80, "B"},
		{mk(core.Low, 21, "l"), 79, "C"},
		{mk(core.Low, 35, "l"), 65, "C"},
		{mk(core.Low, 36, "l"), 64, "D"},
		{mk(core.Low, 50, "l"), 50, "D"},
		{mk(core.Low, 51, "l"), 49, "E"},
		{mk(core.Low, 65, "l"), 35, "E"},
		{mk(core.Low, 66, "l"), 34, "F"},
		{mk(core.Critical, 1, "c"), 75, "C"},
		{mk(core.High, 1, "h"), 88, "B"},
		{mk(core.Medium, 1, "m"), 95, "A"},
		{mk(core.Info, 50, "i"), 100, "A"},
		{mk(core.Critical, 10, "c"), 0, "F"},
		// repeated ID: 25 + 12.5 = 37.5 -> 62.5 -> 63 (round)
		{[]core.Finding{{ID: "d", Severity: core.Critical}, {ID: "d", Severity: core.Critical}}, 63, "D"},
	}
	for i, c := range cases {
		s, g := Grade(c.fs)
		if s != c.score || g != c.grade {
			t.Errorf("case %d: got %d %s want %d %s", i, s, g, c.score, c.grade)
		}
	}
}

func TestOZ014_SummarizeSortFormatFromPath(t *testing.T) {
	sum := Summarize(sample())
	if sum[core.Critical] != 1 || sum[core.Info] != 1 || sum[core.Medium] != 1 {
		t.Fatal(sum)
	}
	fs := SortFindings(sample())
	if fs[0].Severity != core.Critical || fs[4].Severity != core.Info {
		t.Fatal(fs[0].ID)
	}
	orig := sample()
	if orig[0].ID != "low-1" {
		t.Fatal()
	}
	for p, want := range map[string]string{"a.json": "json", "a.JSONL": "jsonl", "a.sarif": "sarif", "r.md": "md", "r.html": "html", "r.htm": "html", "x.bin": ""} {
		if FormatFromPath(p) != want {
			t.Fatalf("%s", p)
		}
	}
}

func TestOZ014_WriteFileAndErrors(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"r.html", "r.sarif", "r.md", "r.json", "r.jsonl"} {
		p := filepath.Join(dir, name)
		if err := WriteFile(p, "", sample(), meta()); err != nil {
			t.Fatal(name, err)
		}
		if st, err := os.Stat(p); err != nil || st.Size() == 0 {
			t.Fatal(name)
		}
	}
	if err := WriteFile(filepath.Join(dir, "r.xyz"), "", nil, Meta{}); err == nil {
		t.Fatal("want error")
	}
	if err := Write(&bytes.Buffer{}, "pdf", nil, Meta{}); err == nil {
		t.Fatal("want error")
	}
}

// OZ-014: SARIF locations for git-history findings ("file:line@commit").
func TestOZ014_SARIFGitHistoryLocation(t *testing.T) {
	loc := sarifLocation(core.Finding{Module: "secrets", Matched: "cfg/app.env:12@abc1234"})
	phys := loc["physicalLocation"].(map[string]any)
	if phys["artifactLocation"].(map[string]any)["uri"] != "cfg/app.env" {
		t.Fatalf("%v", phys)
	}
	if phys["region"].(map[string]any)["startLine"] != 12 {
		t.Fatalf("%v", phys)
	}
	loc = sarifLocation(core.Finding{Module: "secrets", Matched: `C:\w\a.env:7`})
	if loc["physicalLocation"].(map[string]any)["region"].(map[string]any)["startLine"] != 7 {
		t.Fatalf("%v", loc)
	}
}

// OZ-014: attacker-controlled text must not inject raw HTML into Markdown output.
func TestOZ014_MarkdownEscapesHTML(t *testing.T) {
	f := core.Finding{ID: "x", Name: "n<img src=x onerror=alert(1)>", Module: "template", Severity: core.High,
		Matched: "http://t/<script>alert(1)</script>\nline2", Description: "d<b>", Target: "t",
		Extracted: map[string][]string{"title": {"<script>x</script>"}}}
	var b strings.Builder
	if err := Write(&b, "md", []core.Finding{f}, Meta{Tool: "vigil", Target: "<i>t</i>"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<script") || strings.Contains(b.String(), "<img") || strings.Contains(b.String(), "<i>") {
		t.Fatalf("raw HTML in markdown:\n%s", b.String())
	}
}
