package templates

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/atg06/vigil/pkg/core"
)

// OZ-004

func loadIDs(r *LoadResult) string {
	var out []string
	for _, t := range r.Templates {
		out = append(out, t.ID)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestOZ004_LoadDirRecursive(t *testing.T) {
	r := Load([]string{"testdata/lib"}, Filter{})
	// admin-panel, env-file; redis-open + wipe-test are intrusive (dropped); dup + broken are errors; .git ignored
	if got := loadIDs(r); got != "admin-panel,env-file" {
		t.Errorf("ids = %s", got)
	}
	if r.Files != 6 || r.Filtered != 2 || r.Intrusive != 2 || len(r.Errors) != 2 {
		t.Errorf("files=%d filtered=%d intrusive=%d errors=%v", r.Files, r.Filtered, r.Intrusive, r.Errors)
	}
	var sawDup, sawBroken bool
	for _, e := range r.Errors {
		s := e.Error()
		sawDup = sawDup || (strings.Contains(s, "duplicate template id") && strings.Contains(s, "admin-panel"))
		sawBroken = sawBroken || (strings.Contains(s, "broken.yaml") && strings.Contains(s, "invalid regex"))
	}
	if !sawDup || !sawBroken {
		t.Errorf("errors: %v", r.Errors)
	}
	r = Load([]string{"testdata/lib"}, Filter{IncludeIntrusive: true})
	if got := loadIDs(r); got != "admin-panel,env-file,redis-open,wipe-test" {
		t.Errorf("with intrusive: %s", got)
	}
}

func TestOZ004_LoadFilters(t *testing.T) {
	inc := Filter{IncludeIntrusive: true}
	cases := []struct {
		name string
		f    Filter
		want string
	}{
		{"severity-high", Filter{Severities: []core.Severity{core.High}, IncludeIntrusive: true}, "env-file"},
		{"severity-multi", Filter{Severities: []core.Severity{core.High, core.Critical}, IncludeIntrusive: true}, "env-file,redis-open"},
		{"tags-any", Filter{Tags: []string{"panel", "redis"}, IncludeIntrusive: true}, "admin-panel,redis-open"},
		{"tags-list-form", Filter{Tags: []string{"config"}, IncludeIntrusive: true}, "env-file"},
		{"etags", Filter{ExcludeTags: []string{"exposure"}, IncludeIntrusive: true}, "redis-open,wipe-test"},
		{"ids", Filter{IDs: []string{"ENV-FILE", "wipe-test"}, IncludeIntrusive: true}, "env-file,wipe-test"},
		{"combined", Filter{Tags: []string{"exposure"}, ExcludeTags: []string{"panel"}, Severities: []core.Severity{core.High}}, "env-file"},
		{"none", Filter{Tags: []string{"nothing"}, IncludeIntrusive: true}, ""},
		{"default-skips-intrusive", inc, "admin-panel,env-file,redis-open,wipe-test"},
	}
	for _, c := range cases {
		r := Load([]string{"testdata/lib"}, c.f)
		if got := loadIDs(r); got != c.want {
			t.Errorf("%s: %q want %q", c.name, got, c.want)
		}
	}
}

func TestOZ004_LoadSingleFileAndMissing(t *testing.T) {
	r := Load([]string{"testdata/lib/web/admin-panel.yaml", "testdata/lib/web/env-file.yml"}, Filter{})
	if loadIDs(r) != "admin-panel,env-file" || len(r.Errors) != 0 {
		t.Errorf("%s %v", loadIDs(r), r.Errors)
	}
	r = Load([]string{"testdata/does-not-exist"}, Filter{})
	if len(r.Errors) != 1 || len(r.Templates) != 0 {
		t.Errorf("missing path: %+v", r)
	}
}

func TestOZ004_ModelNormalization(t *testing.T) {
	tp := mustParse(t, `id: norm_1
info:
  name: N
  author: "a, b"
  severity: HIGH
  tags: "x, Y ,z"
  reference: "https://a, https://b"
  classification:
    cvss-score: 9.8
    cve-id: CVE-1
  metadata:
    verified: true
    shodan-query: ["a", "b"]
requests:
  - method: get
    path: "{{BaseURL}}/"
    redirects: true
    max-redirects: 3
    matchers-condition: AND
    matchers:
      - type: WORD
        part: HEADER
        condition: AND
        words: ["a"]
tcp:
  - host: "{{Hostname}}"
    port: 25
`)
	if tp.Severity() != core.High || strings.Join(tp.Info.Tags, "|") != "x|Y|z" || strings.Join(tp.Info.Author, "|") != "a|b" {
		t.Errorf("info: %+v", tp.Info)
	}
	if len(tp.HTTP) != 1 || len(tp.Network) != 1 || len(tp.Requests) != 0 || len(tp.TCP) != 0 {
		t.Errorf("aliases not merged: %d %d", len(tp.HTTP), len(tp.Network))
	}
	r := tp.HTTP[0]
	if r.Method != "GET" || r.MatchersCondition != "and" || r.Matchers[0].Type != "word" || r.Matchers[0].Part != "header" || r.Matchers[0].Condition != "and" {
		t.Errorf("normalization: %+v", r)
	}
	if tp.Info.Classification.CVSSScore != 9.8 || tp.Info.Metadata["verified"] != true {
		t.Errorf("classification/metadata: %+v", tp.Info)
	}
	if strings.Join(tp.Protocols(), ",") != "http,tcp" || !tp.HasTag("y") {
		t.Errorf("protocols/tags: %v", tp.Protocols())
	}
	if tp.Intrusive() {
		t.Error("not intrusive")
	}
}

func TestOZ004_ParseErrors(t *testing.T) {
	bad := map[string]string{
		"no id":         "info: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    matchers:\n      - type: status\n        status: [200]\n",
		"bad id":        "id: Bad ID\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n",
		"bad severity":  "id: a\ninfo: {name: x, author: y, severity: nuclear}\nhttp:\n  - path: [/]\n",
		"no protocol":   "id: a\ninfo: {name: x, author: y, severity: info}\n",
		"unsafe":        "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    unsafe: true\n",
		"no path":       "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - method: GET\n",
		"bad attack":    "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    attack: zerg\n",
		"bad matcher":   "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    matchers:\n      - type: magic\n",
		"bad dsl":       "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    matchers:\n      - type: dsl\n        dsl: ['1 +']\n",
		"bad cond":      "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    matchers-condition: xor\n",
		"bad group":     "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    extractors:\n      - type: regex\n        regex: [\"(a)\"]\n        group: 2\n",
		"bad json path": "id: a\ninfo: {name: x, author: y, severity: info}\nhttp:\n  - path: [/]\n    extractors:\n      - type: json\n        json: [\"a.b\"]\n",
		"bad dns type":  "id: a\ninfo: {name: x, author: y, severity: info}\ndns:\n  - type: SRV\n",
		"no net host":   "id: a\ninfo: {name: x, author: y, severity: info}\nnetwork:\n  - port: 1\n",
		"bad yaml":      "id: a\ninfo: [",
	}
	for name, y := range bad {
		if _, err := Parse([]byte(y), "x.yaml"); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestOZ004_Printer(t *testing.T) {
	f := core.Finding{ID: "cve-x", Severity: core.High, Matched: "http://h/p", Meta: map[string]string{"protocol": "http", "matcher-name": "m1"},
		Extracted: map[string][]string{"v": {"1.0", "2.0"}}}
	plain := (&printer{color: false}).Line(f)
	if plain != `[cve-x:m1] [http] [high] http://h/p ["1.0","2.0"]` {
		t.Errorf("plain line: %q", plain)
	}
	col := (&printer{color: true}).Line(f)
	if !strings.Contains(col, "\x1b[") || !strings.Contains(col, "[high]") {
		t.Errorf("colored line: %q", col)
	}
	t.Setenv("NO_COLOR", "1")
	t.Setenv("FORCE_COLOR", "1")
	if useColor(os.Stdout) {
		t.Error("NO_COLOR must win")
	}
	t.Setenv("NO_COLOR", "")
	if !useColor(&strings.Builder{}) {
		t.Error("FORCE_COLOR should enable colors")
	}
	t.Setenv("FORCE_COLOR", "")
	if useColor(&strings.Builder{}) {
		t.Error("non-file writers are never colored by default")
	}
	_ = filepath.Join
}
