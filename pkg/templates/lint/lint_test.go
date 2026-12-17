package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// OZ-017

const okTpl = `id: ok-template
info:
  name: Fine
  author: me
  severity: low
  description: d
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        words: [x]
`

func issues(y string) []Issue { return ValidateData([]byte(y), "t.yaml") }

func find(is []Issue, field, frag string) *Issue {
	for i := range is {
		if strings.HasPrefix(is[i].Field, field) && strings.Contains(is[i].Message, frag) {
			return &is[i]
		}
	}
	return nil
}

func TestOZ017_ValidTemplatePasses(t *testing.T) {
	if is := issues(okTpl); len(is) != 0 {
		t.Fatalf("unexpected: %v", is)
	}
}

func TestOZ017_Cases(t *testing.T) {
	base := func(mut func(string) string) string { return mut(okTpl) }
	cases := []struct {
		name  string
		yaml  string
		field string
		frag  string
		level string
		line  int // 0 = don't check
	}{
		{"missing id", strings.Replace(okTpl, "id: ok-template\n", "", 1), "id", "required", Error, 0},
		{"bad id chars", strings.Replace(okTpl, "ok-template", "Ok Template", 1), "id", "must match", Error, 1},
		{"id leading dash", strings.Replace(okTpl, "ok-template", "-x", 1), "id", "must match", Error, 1},
		{"missing name", strings.Replace(okTpl, "  name: Fine\n", "", 1), "info.name", "required", Error, 0},
		{"missing author", strings.Replace(okTpl, "  author: me\n", "", 1), "info.author", "required", Error, 0},
		{"missing severity", strings.Replace(okTpl, "  severity: low\n", "", 1), "info.severity", "required", Error, 0},
		{"bad severity", strings.Replace(okTpl, "severity: low", "severity: severe", 1), "info.severity", "invalid severity", Error, 5},
		{"no description", strings.Replace(okTpl, "  description: d\n", "", 1), "info.description", "recommended", Warning, 0},
		{"no info", "id: a\nhttp:\n  - path: [/]\n", "info", "required", Error, 0},
		{"no protocol", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\n", "(root)", "at least one protocol", Error, 0},
		{"unknown top key", okTpl + "bogus: 1\n", "bogus", "unknown top-level", Warning, 12},
		{"flow unsupported", okTpl + "flow: |\n  http(1)\n", "flow", "not supported", Warning, 12},
		{"destructive not bool", okTpl + "destructive: maybe\n", "destructive", "true or false", Error, 12},
		{"no path/raw", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nhttp:\n  - method: GET\n    matchers:\n      - type: status\n        status: [200]\n", "http[0]", "path or raw", Error, 4},
		{"bad method", base(func(s string) string { return strings.Replace(s, "  - path:", "  - method: FETCH\n    path:", 1) }), "http[0].method", "invalid HTTP method", Error, 0},
		{"put without destructive", base(func(s string) string { return strings.Replace(s, "  - path:", "  - method: PUT\n    path:", 1) }), "http[0].method", "destructive", Warning, 0},
		{"unsafe", base(func(s string) string {
			return strings.Replace(s, "    matchers:", "    unsafe: true\n    matchers:", 1)
		}), "http[0].unsafe", "not supported", Error, 0},
		{"bad raw", strings.Replace(okTpl, `path: ["{{BaseURL}}/"]`, "raw:\n      - GET", 1), "http[0].raw[0]", "METHOD PATH", Error, 0},
		{"bad attack", base(func(s string) string {
			return strings.Replace(s, "    matchers:", "    attack: zerg\n    payloads:\n      a: [1]\n    matchers:", 1)
		}), "http[0].attack", "invalid attack", Error, 0},
		{"clusterbomb too big", base(func(s string) string {
			l := "[" + strings.TrimSuffix(strings.Repeat("a,", 40), ",") + "]"
			return strings.Replace(s, "    matchers:", "    attack: clusterbomb\n    payloads:\n      a: "+l+"\n      b: "+l+"\n    matchers:", 1)
		}), "http[0].payloads", "max 1000", Error, 0},
		{"attack without payloads", base(func(s string) string {
			return strings.Replace(s, "    matchers:", "    attack: pitchfork\n    matchers:", 1)
		}), "http[0].attack", "no payloads", Warning, 0},
		{"max-redirects", base(func(s string) string {
			return strings.Replace(s, "    matchers:", "    max-redirects: 99\n    matchers:", 1)
		}), "http[0].max-redirects", "between 0 and 20", Error, 0},
		{"matchers-condition", base(func(s string) string {
			return strings.Replace(s, "    matchers:", "    matchers-condition: xor\n    matchers:", 1)
		}), "http[0].matchers-condition", "\"and\" or \"or\"", Error, 0},
		{"no matchers or extractors", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nhttp:\n  - path: [/]\n", "http[0]", "neither matchers nor extractors", Warning, 4},
		{"unknown block key", base(func(s string) string {
			return strings.Replace(s, "    matchers:", "    req-condition: true\n    matchers:", 1)
		}), "http[0].req-condition", "unknown key", Warning, 0},
		{"matcher no type", strings.Replace(okTpl, "      - type: word\n        words: [x]", "      - words: [x]", 1), "http[0].matchers[0].type", "required", Error, 0},
		{"matcher bad type", strings.Replace(okTpl, "type: word", "type: wordz", 1), "http[0].matchers[0].type", "invalid matcher type", Error, 10},
		{"word no words", strings.Replace(okTpl, "        words: [x]", "        part: body", 1), "http[0].matchers[0].words", "needs a non-empty", Error, 0},
		{"empty word", strings.Replace(okTpl, "words: [x]", `words: [""]`, 1), "http[0].matchers[0].words[0]", "empty word", Error, 11},
		{"matcher bad condition", strings.Replace(okTpl, "words: [x]", "words: [x]\n        condition: nand", 1), "http[0].matchers[0].condition", "\"and\" or \"or\"", Error, 0},
		{"ignored field", strings.Replace(okTpl, "words: [x]", "words: [x]\n        status: [200]", 1), "http[0].matchers[0].status", "ignored", Warning, 0},
		{"bad regex", strings.Replace(okTpl, "type: word\n        words: [x]", "type: regex\n        regex: ['(a']", 1), "http[0].matchers[0].regex[0]", "invalid regex", Error, 11},
		{"status range", strings.Replace(okTpl, "type: word\n        words: [x]", "type: status\n        status: [99, 200, 700]", 1), "http[0].matchers[0].status", "out of range", Error, 0},
		{"status type", strings.Replace(okTpl, "type: word\n        words: [x]", "type: status\n        status: [ok]", 1), "http[0].matchers[0].status", "list of integers", Error, 0},
		{"size negative", strings.Replace(okTpl, "type: word\n        words: [x]", "type: size\n        size: [-1]", 1), "http[0].matchers[0].size", "negative", Error, 0},
		{"binary hex", strings.Replace(okTpl, "type: word\n        words: [x]", "type: binary\n        binary: ['abc']", 1), "http[0].matchers[0].binary", "not valid hex", Error, 0},
		{"dsl syntax", strings.Replace(okTpl, "type: word\n        words: [x]", "type: dsl\n        dsl: ['status_code ==']", 1), "http[0].matchers[0].dsl[0]", "dsl:", Error, 11},
		{"dsl unknown func", strings.Replace(okTpl, "type: word\n        words: [x]", "type: dsl\n        dsl: ['frobnicate(body)']", 1), "http[0].matchers[0].dsl[0]", "unknown function", Error, 0},
		{"dsl arity", strings.Replace(okTpl, "type: word\n        words: [x]", "type: dsl\n        dsl: ['len()']", 1), "http[0].matchers[0].dsl[0]", "argument", Error, 0},
		{"negative not bool", strings.Replace(okTpl, "words: [x]", "words: [x]\n        negative: 3", 1), "http[0].matchers[0].negative", "true or false", Error, 0},
		{"extractor no type", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - name: x\n    matchers:", 1), "http[0].extractors[0].type", "required", Error, 0},
		{"extractor bad type", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: xpath\n        xpath: ['//a']\n    matchers:", 1), "http[0].extractors[0].type", "invalid extractor type", Error, 0},
		{"extractor group", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: regex\n        regex: ['(a)(b)']\n        group: 3\n    matchers:", 1), "http[0].extractors[0].group", "only 2 capture", Error, 0},
		{"extractor bad regex", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: regex\n        regex: ['[']\n    matchers:", 1), "http[0].extractors[0].regex[0]", "invalid regex", Error, 0},
		{"extractor json path", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: json\n        json: ['a.b']\n    matchers:", 1), "http[0].extractors[0].json[0]", "must start with", Error, 0},
		{"extractor dsl", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: dsl\n        dsl: ['((']\n    matchers:", 1), "http[0].extractors[0].dsl[0]", "dsl:", Error, 0},
		{"extractor kval missing", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: kval\n    matchers:", 1), "http[0].extractors[0].kval", "needs a non-empty", Error, 0},
		{"internal unnamed", strings.Replace(okTpl, "    matchers:", "    extractors:\n      - type: kval\n        kval: [a]\n        internal: true\n    matchers:", 1), "http[0].extractors[0].internal", "without a name", Warning, 0},
		{"dns no type", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\ndns:\n  - name: x\n    matchers:\n      - type: word\n        words: [a]\n", "dns[0].type", "required", Error, 4},
		{"dns bad type", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\ndns:\n  - type: SRV\n    matchers:\n      - type: word\n        words: [a]\n", "dns[0].type", "unsupported dns type", Error, 4},
		{"dns bad class", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\ndns:\n  - type: A\n    class: CH\n    matchers:\n      - type: word\n        words: [a]\n", "dns[0].class", "IN", Error, 0},
		{"network no host", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nnetwork:\n  - port: 22\n    matchers:\n      - type: word\n        words: [a]\n", "network[0].host", "needs host", Error, 0},
		{"network hex", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nnetwork:\n  - host: [x]\n    inputs:\n      - data: zz\n        type: hex\n    matchers:\n      - type: word\n        words: [a]\n", "network[0].inputs[0].data", "not valid hex", Error, 0},
		{"network input type", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nnetwork:\n  - host: [x]\n    inputs:\n      - data: a\n        type: base64\n    matchers:\n      - type: word\n        words: [a]\n", "network[0].inputs[0].type", "invalid input type", Error, 0},
		{"network read-size", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nnetwork:\n  - host: [x]\n    read-size: 0\n    matchers:\n      - type: word\n        words: [a]\n", "network[0].read-size", "between 1", Error, 0},
		{"tcp alias checked", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\ntcp:\n  - port: 22\n", "tcp[0].host", "needs host", Error, 0},
		{"ssl version", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nssl:\n  - min_version: sslv3\n    matchers:\n      - type: dsl\n        dsl: ['true']\n", "ssl[0].min_version", "invalid min_version", Error, 0},
		{"block not mapping", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nhttp:\n  - just a string\n", "http[0]", "must be a mapping", Error, 0},
		{"http not list", "id: a\ninfo: {name: n, author: a, severity: info, description: d}\nhttp: nope\n", "http", "must be a list", Error, 0},
		{"yaml error", "id: a\ninfo: [", "(yaml)", "yaml:", Error, 2},
		{"not a mapping", "- a\n- b\n", "(root)", "mapping", Error, 0},
	}
	for _, c := range cases {
		is := issues(c.yaml)
		got := find(is, c.field, c.frag)
		if got == nil {
			t.Errorf("%s: no issue %q/%q in %v", c.name, c.field, c.frag, is)
			continue
		}
		if got.Severity != c.level {
			t.Errorf("%s: severity %s want %s", c.name, got.Severity, c.level)
		}
		if c.line > 0 && got.Line != c.line {
			t.Errorf("%s: line %d want %d (%v)", c.name, got.Line, c.line, got)
		}
		if got.File != "t.yaml" {
			t.Errorf("%s: file %q", c.name, got.File)
		}
	}
	if len(cases) < 55 {
		t.Errorf("only %d cases", len(cases))
	}
}

func TestOZ017_LinePointsAtMatcherInList(t *testing.T) {
	y := `id: a
info:
  name: n
  author: a
  severity: info
  description: d
http:
  - path: [/]
    matchers:
      - type: word
        words: [ok]
      - type: regex
        regex:
          - fine
          - "(broken"
`
	got := find(issues(y), "http[0].matchers[1].regex[1]", "invalid regex")
	if got == nil {
		t.Fatalf("issues: %v", issues(y))
	}
	// the exact list item is not addressable, but the regex key line must be reported
	if got.Line != 13 && got.Line != 15 && got.Line != 16 {
		t.Errorf("line = %d", got.Line)
	}
	second := `id: a
info: {name: n, author: a, severity: info, description: d}
http:
  - path: [/]
    matchers:
      - type: status
        status: [200]
  - path: [/b]
    matchers:
      - type: wrong
`
	g := find(issues(second), "http[1].matchers[0].type", "invalid matcher type")
	if g == nil || g.Line != 10 {
		t.Errorf("second block: %v", g)
	}
}

func TestOZ017_DirectoryAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a/one.yaml", okTpl)
	write("b/two.yml", okTpl) // duplicate id
	write("c/three.yaml", strings.Replace(okTpl, "ok-template", "other", 1))
	write("c/notes.txt", "not a template")
	write(".hidden/skip.yaml", "garbage: [")
	is := Validate(dir)
	e, w := Count(is)
	if e != 1 || w != 0 {
		t.Fatalf("errors=%d warnings=%d: %v", e, w, is)
	}
	if !strings.Contains(is[0].Message, "duplicate template id") || !strings.HasSuffix(is[0].File, "two.yml") || is[0].Line != 1 {
		t.Errorf("dup issue: %+v", is[0])
	}
	if got := Validate(filepath.Join(dir, "nope")); len(got) != 1 || got[0].Severity != Error {
		t.Errorf("missing path: %v", got)
	}
	if s := is[0].String(); !strings.Contains(s, "two.yml:1: error: id:") {
		t.Errorf("String() = %q", s)
	}
}

func TestOZ017_Fixtures(t *testing.T) {
	is := Validate("../testdata/bad")
	e, _ := Count(is)
	if e < 10 {
		t.Errorf("bad fixtures produced only %d errors", e)
	}
	for _, f := range []string{"missing-fields.yaml", "no-protocol.yaml", "yaml-syntax.yaml"} {
		seen := false
		for _, i := range is {
			if strings.HasSuffix(i.File, f) && i.Severity == Error {
				seen = true
			}
		}
		if !seen {
			t.Errorf("no error for %s", f)
		}
	}
	good := Validate("../testdata/lib/web/admin-panel.yaml")
	if e, _ := Count(good); e != 0 {
		t.Errorf("good fixture: %v", good)
	}
	if e, w := Count(Validate("../testdata/lib/net/destructive.yaml")); e != 0 || w != 0 {
		t.Errorf("destructive fixture: errors=%d warnings=%d", e, w)
	}
}

func TestOZ017_DSLWithTemplateVars(t *testing.T) {
	y := strings.Replace(okTpl, "type: word\n        words: [x]", "type: dsl\n        dsl: ['contains(body, {{token}}) && status_code == 200']", 1)
	if is := issues(y); len(is) != 0 {
		t.Errorf("{{var}} in dsl must compile: %v", is)
	}
}

// OZ-005: CAA is only a warning ("unsupported"), never an error.
func TestOZ005_LintCAAUnsupportedWarning(t *testing.T) {
	is := issues(strings.Replace(okTpl, "http:\n  - path: [\"{{BaseURL}}/\"]", "dns:\n  - type: CAA\n    name: \"{{FQDN}}\"", 1))
	w := find(is, "dns", "CAA")
	if w == nil || w.Severity != Warning {
		t.Fatalf("want CAA warning, got %+v", is)
	}
	for _, i := range is {
		if i.Severity == Error {
			t.Fatalf("unexpected error: %v", i)
		}
	}
}
