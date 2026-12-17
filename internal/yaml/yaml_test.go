// OZ-001 — YAML ayrıştırıcı testleri (yalnız sahte veri).
package yaml

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, src string) any {
	t.Helper()
	v, err := Unmarshal([]byte(src))
	if err != nil {
		t.Fatalf("beklenmeyen hata: %v\nkaynak:\n%s", err, src)
	}
	return v
}

func expect(t *testing.T, src string, want any) {
	t.Helper()
	got := mustParse(t, src)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sonuç farklı\nkaynak:\n%s\nbeklenen: %#v\nalınan:   %#v", src, want, got)
	}
}

func expectErr(t *testing.T, src, contains string) {
	t.Helper()
	_, err := Unmarshal([]byte(src))
	if err == nil {
		t.Fatalf("hata bekleniyordu; kaynak:\n%s", src)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("hata %q içermeli, alınan: %v", contains, err)
	}
	if !strings.HasPrefix(err.Error(), "yaml: line ") {
		t.Fatalf("hata 'yaml: line N:' ile başlamalı: %v", err)
	}
}

type M = map[string]any
type L = []any

func TestOZ001_SimpleMap(t *testing.T) {
	expect(t, "a: 1\nb: two\nc: true\n", M{"a": 1, "b": "two", "c": true})
}

func TestOZ001_Empty(t *testing.T) {
	expect(t, "", nil)
	expect(t, "\n# yalnız yorum\n\n", nil)
}

func TestOZ001_NestedMap(t *testing.T) {
	expect(t, "a:\n  b:\n    c: 1\n  d: 2\ne: 3\n", M{"a": M{"b": M{"c": 1}, "d": 2}, "e": 3})
}

func TestOZ001_SimpleList(t *testing.T) {
	expect(t, "- a\n- b\n- 3\n", L{"a", "b", 3})
}

func TestOZ001_ListUnderKeyIndented(t *testing.T) {
	expect(t, "k:\n  - a\n  - b\n", M{"k": L{"a", "b"}})
}

func TestOZ001_ListUnderKeySameIndent(t *testing.T) {
	expect(t, "k:\n- a\n- b\nz: 1\n", M{"k": L{"a", "b"}, "z": 1})
}

func TestOZ001_ListOfMaps(t *testing.T) {
	src := "- name: a\n  v: 1\n- name: b\n  v: 2\n"
	expect(t, src, L{M{"name": "a", "v": 1}, M{"name": "b", "v": 2}})
}

func TestOZ001_ListOfMapsWithNestedList(t *testing.T) {
	src := "items:\n  - id: 1\n    tags:\n      - x\n      - y\n  - id: 2\n"
	expect(t, src, M{"items": L{M{"id": 1, "tags": L{"x", "y"}}, M{"id": 2}}})
}

func TestOZ001_ListItemMapKeyWithListSameIndentAsKey(t *testing.T) {
	src := "- key:\n  - a\n  - b\n"
	expect(t, src, L{M{"key": L{"a", "b"}}})
}

func TestOZ001_NestedLists(t *testing.T) {
	expect(t, "- - a\n  - b\n- - c\n", L{L{"a", "b"}, L{"c"}})
}

func TestOZ001_EmptyListItemIsNil(t *testing.T) {
	expect(t, "-\n- a\n", L{nil, "a"})
}

func TestOZ001_EmptyValueIsNil(t *testing.T) {
	expect(t, "a:\nb: 1\nc:\n", M{"a": nil, "b": 1, "c": nil})
}

func TestOZ001_NullAndBoolForms(t *testing.T) {
	expect(t, "a: ~\nb: null\nc: Null\nd: true\ne: False\nf: TRUE\n",
		M{"a": nil, "b": nil, "c": nil, "d": true, "e": false, "f": true})
}

func TestOZ001_Numbers(t *testing.T) {
	got := mustParse(t, "i: 42\nn: -7\np: +5\nf: 3.14\ne: 1e3\nh: 0x1F\no: 0o17\nz: 0\n").(M)
	want := M{"i": 42, "n": -7, "p": 5, "f": 3.14, "e": 1000.0, "h": 31, "o": 15, "z": 0}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("alınan %#v beklenen %#v", got, want)
	}
}

func TestOZ001_SpecialFloats(t *testing.T) {
	got := mustParse(t, "a: .inf\nb: -.inf\nc: .nan\n").(M)
	if !math.IsInf(got["a"].(float64), 1) || !math.IsInf(got["b"].(float64), -1) || !math.IsNaN(got["c"].(float64)) {
		t.Fatalf("özel float hatalı: %#v", got)
	}
}

func TestOZ001_NumberLikeStringsStayStrings(t *testing.T) {
	expect(t, "v: 1.2.3\nz: 01234\nu: 10.0.0.1\nd: 12abc\n", M{"v": "1.2.3", "z": "01234", "u": "10.0.0.1", "d": "12abc"})
}

func TestOZ001_BigIntFallsBackToFloat(t *testing.T) {
	got := mustParse(t, "a: 99999999999999999999\n").(M)
	if _, ok := got["a"].(float64); !ok {
		t.Fatalf("float bekleniyordu: %#v", got)
	}
}

func TestOZ001_DoubleQuotedEscapes(t *testing.T) {
	src := `a: "line1\nline2\ttab \"q\" back\\slash \u00e9 \x41 \/"` + "\n"
	expect(t, src, M{"a": "line1\nline2\ttab \"q\" back\\slash é A /"})
}

func TestOZ001_SingleQuoted(t *testing.T) {
	expect(t, "a: 'it''s \\n raw'\n", M{"a": `it's \n raw`})
}

func TestOZ001_QuotedKeepsTypeAsString(t *testing.T) {
	expect(t, "a: \"123\"\nb: 'true'\nc: \"\"\nd: '~'\n", M{"a": "123", "b": "true", "c": "", "d": "~"})
}

func TestOZ001_QuotedKeys(t *testing.T) {
	expect(t, "\"a b\": 1\n'c: d': 2\n\"x\\\"y\": 3\n", M{"a b": 1, "c: d": 2, "x\"y": 3})
}

func TestOZ001_Comments(t *testing.T) {
	src := "# başlık\na: 1 # son\n  # girintili yorum\nb: \"x # y\" # yorum\nc: 'p # q'\nd: url#frag\n"
	expect(t, src, M{"a": 1, "b": "x # y", "c": "p # q", "d": "url#frag"})
}

func TestOZ001_CommentInList(t *testing.T) {
	expect(t, "- a # c1\n# arada\n- \"b#\" # c2\n", L{"a", "b#"})
}

func TestOZ001_DocumentStart(t *testing.T) {
	expect(t, "---\na: 1\n", M{"a": 1})
	expect(t, "# c\n---\na: 1\n", M{"a": 1})
}

func TestOZ001_DocumentEndTruncates(t *testing.T) {
	expect(t, "a: 1\n---\nb: 2\n", M{"a": 1})
	expect(t, "a: 1\n...\n", M{"a": 1})
}

func TestOZ001_LiteralBlock(t *testing.T) {
	src := "s: |\n  line1\n  line2\n\n    indented\nafter: 1\n"
	expect(t, src, M{"s": "line1\nline2\n\n  indented\n", "after": 1})
}

func TestOZ001_LiteralStrip(t *testing.T) {
	expect(t, "s: |-\n  a\n  b\n\nk: 1\n", M{"s": "a\nb", "k": 1})
}

func TestOZ001_LiteralKeep(t *testing.T) {
	expect(t, "s: |+\n  a\n\n\nk: 1\n", M{"s": "a\n\n\n", "k": 1})
}

func TestOZ001_FoldedBlock(t *testing.T) {
	src := "s: >\n  one\n  two\n\n  three\n"
	expect(t, src, M{"s": "one two\nthree\n"})
}

func TestOZ001_FoldedStripAndKeep(t *testing.T) {
	expect(t, "a: >-\n  x\n  y\nb: >+\n  p\n  q\n\nc: 1\n", M{"a": "x y", "b": "p q\n\n", "c": 1})
}

func TestOZ001_FoldedMoreIndentedKeepsNewline(t *testing.T) {
	expect(t, "s: >\n  a\n    b\n  c\n", M{"s": "a\n  b\nc\n"})
}

func TestOZ001_BlockScalarKeepsHashAndColon(t *testing.T) {
	src := "s: |\n  # not comment\n  k: v\n  - not list\n"
	expect(t, src, M{"s": "# not comment\nk: v\n- not list\n"})
}

func TestOZ001_BlockScalarInList(t *testing.T) {
	src := "- |\n  a\n  b\n- >-\n  c\n  d\n- e\n"
	expect(t, src, L{"a\nb\n", "c d", "e"})
}

func TestOZ001_BlockScalarInListMap(t *testing.T) {
	src := "- body: |\n    {\"a\": 1}\n    x\n  name: n\n"
	expect(t, src, L{M{"body": "{\"a\": 1}\nx\n", "name": "n"}})
}

func TestOZ001_BlockScalarEmpty(t *testing.T) {
	expect(t, "a: |\nb: 1\n", M{"a": "", "b": 1})
}

func TestOZ001_BlockScalarExplicitIndent(t *testing.T) {
	expect(t, "a: |2\n    two extra\n  x\n", M{"a": "  two extra\nx\n"})
}

func TestOZ001_FlowSequence(t *testing.T) {
	expect(t, "a: [x, \"b, c\", 3, 'q', true, ~, 1.5]\n", M{"a": L{"x", "b, c", 3, "q", true, nil, 1.5}})
}

func TestOZ001_FlowMapAndNested(t *testing.T) {
	expect(t, "a: {x: 1, b: [p, q], c: {d: e}, \"k k\": 'v'}\n",
		M{"a": M{"x": 1, "b": L{"p", "q"}, "c": M{"d": "e"}, "k k": "v"}})
}

func TestOZ001_FlowEmptyAndTrailingComma(t *testing.T) {
	expect(t, "a: []\nb: {}\nc: [1, 2,]\n", M{"a": L{}, "b": M{}, "c": L{1, 2}})
}

func TestOZ001_FlowMultiline(t *testing.T) {
	src := "a: [\n  one,\n  two, # yorum\n  three\n]\nb: {x: 1,\n  y: 2}\n"
	expect(t, src, M{"a": L{"one", "two", "three"}, "b": M{"x": 1, "y": 2}})
}

func TestOZ001_FlowInList(t *testing.T) {
	expect(t, "- [a, b]\n- {k: v}\n", L{L{"a", "b"}, M{"k": "v"}})
}

func TestOZ001_FlowUrlAndColonInPlain(t *testing.T) {
	expect(t, "a: [http://x.io/p, a:b]\n", M{"a": L{"http://x.io/p", "a:b"}})
}

func TestOZ001_FlowKeyWithoutValue(t *testing.T) {
	expect(t, "a: {k, j: 1}\n", M{"a": M{"k": nil, "j": 1}})
}

func TestOZ001_TopLevelFlow(t *testing.T) {
	expect(t, "[1, 2]\n", L{1, 2})
	expect(t, "{a: 1}\n", M{"a": 1})
}

func TestOZ001_QuotedColonItemIsString(t *testing.T) {
	expect(t, "- \"Server: x\"\n- 'Content-Type: text/html'\n", L{"Server: x", "Content-Type: text/html"})
}

func TestOZ001_UnquotedColonItemIsMap(t *testing.T) {
	expect(t, "- Server: x\n- Content-Type: text/html\n", L{M{"Server": "x"}, M{"Content-Type": "text/html"}})
}

func TestOZ001_ValueWithColonSpaceStaysString(t *testing.T) {
	expect(t, "a: b: c\nurl: http://x.io:8080/p?q=1\n", M{"a": "b: c", "url": "http://x.io:8080/p?q=1"})
}

func TestOZ001_PlainMultilineContinuation(t *testing.T) {
	src := "d: first line\n  second line\n\n  third\nn: 1\n"
	expect(t, src, M{"d": "first line second line\nthird", "n": 1})
}

func TestOZ001_PlainMultilineInList(t *testing.T) {
	expect(t, "- aaa\n  bbb\n- ccc\n", L{"aaa bbb", "ccc"})
}

func TestOZ001_QuotedMultiline(t *testing.T) {
	src := "a: \"one\n  two\n\n  three\"\nb: 1\n"
	expect(t, src, M{"a": "one two\nthree", "b": 1})
}

func TestOZ001_BlankLinesBetweenEntries(t *testing.T) {
	expect(t, "a: 1\n\n\nb:\n\n  c: 2\n\n", M{"a": 1, "b": M{"c": 2}})
}

func TestOZ001_CRLF(t *testing.T) {
	expect(t, "a: 1\r\nb:\r\n  - x\r\n  - y\r\ns: |\r\n  l1\r\n  l2\r\n", M{"a": 1, "b": L{"x", "y"}, "s": "l1\nl2\n"})
}

func TestOZ001_BOM(t *testing.T) {
	expect(t, "\ufeffa: 1\n", M{"a": 1})
}

func TestOZ001_DuplicateKeyLastWins(t *testing.T) {
	expect(t, "a: 1\na: 2\n", M{"a": 2})
}

func TestOZ001_TopLevelScalar(t *testing.T) {
	expect(t, "hello world\n", "hello world")
	expect(t, "42\n", 42)
}

func TestOZ001_UnicodeValues(t *testing.T) {
	expect(t, "ad: Şişli Çiçek\n\"anahtar-ğ\": değer\n", M{"ad": "Şişli Çiçek", "anahtar-ğ": "değer"})
}

func TestOZ001_DashPrefixedPlain(t *testing.T) {
	expect(t, "- -1\n- -abc\n- --flag\n", L{-1, "-abc", "--flag"})
}

func TestOZ001_ErrorTabIndent(t *testing.T) {
	expectErr(t, "a:\n\tb: 1\n", "line 2")
	expectErr(t, "a:\n\tb: 1\n", "tab")
}

func TestOZ001_ErrorBadIndent(t *testing.T) {
	expectErr(t, "a: 1\n  b: 2\n", "line 2")
	expectErr(t, "a:\n    b: 1\n   c: 2\n", "line 3")
}

func TestOZ001_ErrorMissingColon(t *testing.T) {
	expectErr(t, "a: 1\njust text\n", "line 2")
}

func TestOZ001_ErrorUnterminatedQuote(t *testing.T) {
	expectErr(t, "a: \"abc\nb: 1\n", "unterminated")
}

func TestOZ001_ErrorUnterminatedFlow(t *testing.T) {
	expectErr(t, "x: 1\na: [1, 2\n", "line 2")
	expectErr(t, "a: {k: v\n", "unterminated")
}

func TestOZ001_ErrorBadEscape(t *testing.T) {
	expectErr(t, "a: \"bad \\q\"\n", "escape")
	expectErr(t, "a: \"\\u12\"\n", "unicode")
}

func TestOZ001_ErrorTrailingAfterQuote(t *testing.T) {
	expectErr(t, "a: \"x\" y\n", "line 1")
}

func TestOZ001_ErrorTrailingAfterFlow(t *testing.T) {
	expectErr(t, "a: [1] x\n", "after flow")
}

func TestOZ001_ErrorMappingInPlainContinuation(t *testing.T) {
	expectErr(t, "a: text\n  b: 2\n", "line 2")
}

func TestOZ001_ErrorSeqInsideMapSameLevel(t *testing.T) {
	expectErr(t, "a: 1\n- x\n", "line 2")
}

func TestOZ001_ErrorLineNumberAfterBlockScalar(t *testing.T) {
	expectErr(t, "s: |\n  a\n  b\nk 1\n", "line 4")
}

func TestOZ001_ErrorBadBlockHeader(t *testing.T) {
	expectErr(t, "a: |x\n  v\n", "block scalar")
}

func TestOZ001_ErrorDepthLimit(t *testing.T) {
	src := "a: " + strings.Repeat("[", 500) + strings.Repeat("]", 500) + "\n"
	expectErr(t, src, "depth")
}

// ---- gerçekçi Nuclei şablonu ----

const nucleiTemplate = `# Örnek: açığa çıkmış .env dosyası (sahte)
id: exposed-env-file

info:
  name: Exposed .env file
  author: vigil,atg06
  severity: high
  description: |
    Web kökünde .env dosyası okunabiliyor.
    Gizli anahtarlar sızmış olabilir.
  reference:
    - https://example.com/docs/env
    - "https://example.com/a: b"
  tags: exposure,config,env
  metadata:
    max-request: 2
    verified: true

http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
      - "{{BaseURL}}/.env.backup"

    headers:
      Accept: "text/plain, */*"
      X-Test: 'a # b'

    stop-at-first-match: true
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "DB_PASSWORD="
          - APP_KEY=
        condition: or

      - type: status
        status:
          - 200

      - type: word
        part: header
        negative: true
        words: ["text/html"]

    extractors:
      - type: regex
        part: body
        name: secret
        group: 1
        regex:
          - 'APP_KEY=([A-Za-z0-9+/=]+)'
        internal: false
`

func TestOZ001_NucleiTemplateParse(t *testing.T) {
	v := mustParse(t, nucleiTemplate).(M)
	if v["id"] != "exposed-env-file" {
		t.Fatalf("id: %v", v["id"])
	}
	info := v["info"].(M)
	if info["severity"] != "high" || info["author"] != "vigil,atg06" || info["tags"] != "exposure,config,env" {
		t.Fatalf("info hatalı: %#v", info)
	}
	if info["description"] != "Web kökünde .env dosyası okunabiliyor.\nGizli anahtarlar sızmış olabilir.\n" {
		t.Fatalf("description: %q", info["description"])
	}
	refs := info["reference"].(L)
	if len(refs) != 2 || refs[1] != "https://example.com/a: b" {
		t.Fatalf("reference: %#v", refs)
	}
	if md := info["metadata"].(M); md["max-request"] != 2 || md["verified"] != true {
		t.Fatalf("metadata: %#v", md)
	}
	reqs := v["http"].(L)
	if len(reqs) != 1 {
		t.Fatalf("http uzunluğu: %d", len(reqs))
	}
	r := reqs[0].(M)
	if r["method"] != "GET" || r["matchers-condition"] != "and" || r["stop-at-first-match"] != true {
		t.Fatalf("istek hatalı: %#v", r)
	}
	if !reflect.DeepEqual(r["path"], L{"{{BaseURL}}/.env", "{{BaseURL}}/.env.backup"}) {
		t.Fatalf("path: %#v", r["path"])
	}
	if h := r["headers"].(M); h["Accept"] != "text/plain, */*" || h["X-Test"] != "a # b" {
		t.Fatalf("headers: %#v", h)
	}
	ms := r["matchers"].(L)
	if len(ms) != 3 {
		t.Fatalf("matchers: %d", len(ms))
	}
	m0 := ms[0].(M)
	if m0["type"] != "word" || m0["part"] != "body" || m0["condition"] != "or" ||
		!reflect.DeepEqual(m0["words"], L{"DB_PASSWORD=", "APP_KEY="}) {
		t.Fatalf("matcher0: %#v", m0)
	}
	if !reflect.DeepEqual(ms[1].(M)["status"], L{200}) {
		t.Fatalf("matcher1: %#v", ms[1])
	}
	m2 := ms[2].(M)
	if m2["negative"] != true || !reflect.DeepEqual(m2["words"], L{"text/html"}) {
		t.Fatalf("matcher2: %#v", m2)
	}
	ex := r["extractors"].(L)[0].(M)
	if ex["type"] != "regex" || ex["group"] != 1 || ex["internal"] != false ||
		!reflect.DeepEqual(ex["regex"], L{"APP_KEY=([A-Za-z0-9+/=]+)"}) {
		t.Fatalf("extractor: %#v", ex)
	}
}

type nInfo struct {
	Name        string            `yaml:"name"`
	Author      []string          `yaml:"author"`
	Severity    string            `yaml:"severity"`
	Description string            `yaml:"description,omitempty"`
	Reference   []string          `yaml:"reference"`
	Tags        []string          `yaml:"tags"`
	Metadata    map[string]any    `yaml:"metadata"`
	Extra       map[string]string `yaml:"extra"`
}

type nMatcher struct {
	Type      string   `yaml:"type"`
	Part      string   `yaml:"part"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Status    []int    `yaml:"status"`
	Negative  bool     `yaml:"negative"`
	Condition string   `yaml:"condition"`
}

type nExtractor struct {
	Type  string   `yaml:"type"`
	Name  string   `yaml:"name"`
	Group int      `yaml:"group"`
	Regex []string `yaml:"regex"`
}

type nRequest struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Headers           map[string]string `yaml:"headers"`
	MatchersCondition string            `yaml:"matchers-condition"`
	StopAtFirstMatch  bool              `yaml:"stop-at-first-match"`
	Matchers          []nMatcher        `yaml:"matchers"`
	Extractors        []nExtractor      `yaml:"extractors"`
	Unknown           string            `yaml:"-"`
}

type nTemplate struct {
	ID   string     `yaml:"id"`
	Info nInfo      `yaml:"info"`
	HTTP []nRequest `yaml:"http"`
	Ptr  *nInfo     `yaml:"ptr"`
}

func TestOZ001_DecodeNucleiTemplate(t *testing.T) {
	var tpl nTemplate
	if err := Decode([]byte(nucleiTemplate), &tpl); err != nil {
		t.Fatal(err)
	}
	if tpl.ID != "exposed-env-file" || tpl.Info.Severity != "high" {
		t.Fatalf("temel alanlar: %+v", tpl)
	}
	if !reflect.DeepEqual(tpl.Info.Tags, []string{"exposure,config,env"}) {
		t.Fatalf("tags tekil dönüşüm: %#v", tpl.Info.Tags)
	}
	if !reflect.DeepEqual(tpl.Info.Author, []string{"vigil,atg06"}) {
		t.Fatalf("author: %#v", tpl.Info.Author)
	}
	if len(tpl.HTTP) != 1 || len(tpl.HTTP[0].Matchers) != 3 || len(tpl.HTTP[0].Extractors) != 1 {
		t.Fatalf("http: %+v", tpl.HTTP)
	}
	r := tpl.HTTP[0]
	if r.MatchersCondition != "and" || !r.StopAtFirstMatch || r.Headers["X-Test"] != "a # b" {
		t.Fatalf("istek: %+v", r)
	}
	if !reflect.DeepEqual(r.Matchers[1].Status, []int{200}) || !r.Matchers[2].Negative {
		t.Fatalf("matchers: %+v", r.Matchers)
	}
	if r.Extractors[0].Group != 1 || r.Extractors[0].Regex[0] != "APP_KEY=([A-Za-z0-9+/=]+)" {
		t.Fatalf("extractors: %+v", r.Extractors)
	}
	if tpl.Info.Metadata["max-request"] != 2 || tpl.Ptr != nil {
		t.Fatalf("metadata/ptr: %+v", tpl)
	}
}

func TestOZ001_DecodeSingleValueToSlice(t *testing.T) {
	var v struct {
		Tags  []string `yaml:"tags"`
		Words []string `yaml:"words"`
		Codes []int    `yaml:"codes"`
	}
	if err := Decode([]byte("tags: one\nwords: [a, 5, true]\ncodes: 404\n"), &v); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v.Tags, []string{"one"}) || !reflect.DeepEqual(v.Words, []string{"a", "5", "true"}) ||
		!reflect.DeepEqual(v.Codes, []int{404}) {
		t.Fatalf("%+v", v)
	}
}

func TestOZ001_DecodeScalarKinds(t *testing.T) {
	var v struct {
		S   string        `yaml:"s"`
		N   int           `yaml:"n"`
		F   float64       `yaml:"f"`
		B   bool          `yaml:"b"`
		FI  float64       `yaml:"fi"`
		U   uint16        `yaml:"u"`
		D   time.Duration `yaml:"d"`
		Any any           `yaml:"any"`
		Skp string        `yaml:"-"`
		Def string
	}
	src := "s: 12\nn: 7\nf: 2.5\nb: true\nfi: 3\nu: 80\nd: 1m30s\nany: [1, a]\nSkp: no\ndef: yes-val\n"
	if err := Decode([]byte(src), &v); err != nil {
		t.Fatal(err)
	}
	if v.S != "12" || v.N != 7 || v.F != 2.5 || !v.B || v.FI != 3 || v.U != 80 || v.D != 90*time.Second ||
		!reflect.DeepEqual(v.Any, L{1, "a"}) || v.Skp != "" || v.Def != "yes-val" {
		t.Fatalf("%+v", v)
	}
}

func TestOZ001_DecodeMapsAndPointers(t *testing.T) {
	type inner struct {
		X int `yaml:"x"`
	}
	var v struct {
		MS  map[string]string `yaml:"ms"`
		MA  map[string]any    `yaml:"ma"`
		MI  map[string]inner  `yaml:"mi"`
		P   *inner            `yaml:"p"`
		LS  []inner           `yaml:"ls"`
		Nil *inner            `yaml:"nil"`
	}
	src := "ms: {a: 1, b: x}\nma: {k: [1, 2], j: {z: 1}}\nmi:\n  one: {x: 1}\np:\n  x: 9\nls:\n  - x: 1\n  - x: 2\nnil:\n"
	if err := Decode([]byte(src), &v); err != nil {
		t.Fatal(err)
	}
	if v.MS["a"] != "1" || v.MS["b"] != "x" || !reflect.DeepEqual(v.MA["k"], L{1, 2}) || v.MI["one"].X != 1 ||
		v.P == nil || v.P.X != 9 || len(v.LS) != 2 || v.LS[1].X != 2 || v.Nil != nil {
		t.Fatalf("%+v", v)
	}
}

func TestOZ001_DecodeInlineEmbedded(t *testing.T) {
	type Base struct {
		ID string `yaml:"id"`
	}
	var v struct {
		Base `yaml:",inline"`
		Name string `yaml:"name"`
	}
	if err := Decode([]byte("id: i1\nname: n1\n"), &v); err != nil {
		t.Fatal(err)
	}
	if v.ID != "i1" || v.Name != "n1" {
		t.Fatalf("%+v", v)
	}
}

func TestOZ001_DecodeUnknownKeysIgnored(t *testing.T) {
	var v struct {
		A int `yaml:"a"`
	}
	if err := Decode([]byte("a: 1\nzzz: {q: 1}\n"), &v); err != nil || v.A != 1 {
		t.Fatalf("err=%v v=%+v", err, v)
	}
}

func TestOZ001_DecodeTypeErrorsHavePath(t *testing.T) {
	var v struct {
		A struct {
			B int `yaml:"b"`
		} `yaml:"a"`
	}
	err := Decode([]byte("a:\n  b: text\n"), &v)
	if err == nil || !strings.Contains(err.Error(), "a.b") {
		t.Fatalf("yol içeren hata bekleniyordu: %v", err)
	}
	var bad struct {
		L []string `yaml:"l"`
	}
	if err := Decode([]byte("l:\n  - {a: 1}\n"), &bad); err == nil || !strings.Contains(err.Error(), "l[0]") {
		t.Fatalf("liste yolu: %v", err)
	}
}

func TestOZ001_DecodeParseErrorPropagates(t *testing.T) {
	var v struct{ A int }
	err := Decode([]byte("a: 1\n b: 2\n"), &v)
	if err == nil || !strings.HasPrefix(err.Error(), "yaml: line 2") {
		t.Fatalf("%v", err)
	}
}

func TestOZ001_DecodeNeedsPointer(t *testing.T) {
	var v struct{ A int }
	if err := Decode([]byte("a: 1\n"), v); err == nil {
		t.Fatal("işaretçi olmayan hedef reddedilmeli")
	}
	if err := Decode([]byte("a: 1\n"), nil); err == nil {
		t.Fatal("nil hedef reddedilmeli")
	}
}

func TestOZ001_DecodeIntoAnyAndEmptyDoc(t *testing.T) {
	var a any
	if err := Decode([]byte("k: [1, 2]\n"), &a); err != nil || !reflect.DeepEqual(a, M{"k": L{1, 2}}) {
		t.Fatalf("%v %#v", err, a)
	}
	var s struct{ A int }
	if err := Decode([]byte(""), &s); err != nil || s.A != 0 {
		t.Fatalf("%v", err)
	}
}

func TestOZ001_DecodeInvalidDuration(t *testing.T) {
	var v struct {
		D time.Duration `yaml:"d"`
	}
	if err := Decode([]byte("d: abc\n"), &v); err == nil {
		t.Fatal("geçersiz süre hata vermeli")
	}
}

func TestOZ001_RealisticDNSAndNetworkTemplate(t *testing.T) {
	src := `id: spf-missing
info:
  name: "SPF kaydı eksik"
  severity: low
dns:
  - name: "{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=spf1"]
        negative: true
tcp:
  - inputs:
      - data: "\r\n"
    host: ["{{Hostname}}"]
    read-size: 1024
`
	v := mustParse(t, src).(M)
	d := v["dns"].(L)[0].(M)
	if d["name"] != "{{FQDN}}" || d["type"] != "TXT" {
		t.Fatalf("%#v", d)
	}
	tcp := v["tcp"].(L)[0].(M)
	if tcp["inputs"].(L)[0].(M)["data"] != "\r\n" || tcp["read-size"] != 1024 ||
		!reflect.DeepEqual(tcp["host"], L{"{{Hostname}}"}) {
		t.Fatalf("%#v", tcp)
	}
}

// OZ-001: hard inputs must yield errors, never panics or runaway recursion.
func TestOZ001_HardInputsNoPanic(t *testing.T) {
	deep := strings.Repeat("[", 200000) + strings.Repeat("]", 200000)
	for _, in := range []string{deep, strings.Repeat("{a: ", 100000), strings.Repeat("- ", 100000) + "x", "a: \"unterminated\n", "a: [1, 2\n",
		"a: |\n\ttab\n", "\"k\": 1\n? \n", "a: \"x\" y\n", "\x00\xff: 1\n", "a: 'it''s'\nb: \"\\u00e9\\x41\"\n"} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on %.30q: %v", in, r)
				}
			}()
			_, _ = Unmarshal([]byte(in))
		}()
	}
	v, err := Unmarshal([]byte("a: |-\n  l1\n\n  l2\n\nb: http://x.com/#frag # c\nc: 'e # f'\n"))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"] != "l1\n\nl2" || m["b"] != "http://x.com/#frag" || m["c"] != "e # f" {
		t.Fatalf("%#v", m)
	}
}
