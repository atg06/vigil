// Package lint validates Vigil/Nuclei-style template files without running them. OZ-017
package lint

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/atg06/vigil/internal/yaml"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/templates/dsl"
)

// Severity levels of an Issue.
const (
	Error   = "error"
	Warning = "warning"
)

// Issue is one validation finding. Line is 0 when it cannot be located.
type Issue struct {
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Field    string `json:"field"`
	Message  string `json:"message"`
	Severity string `json:"severity"` // "error" | "warning"
}

func (i Issue) String() string {
	loc := i.File
	if i.Line > 0 {
		loc = fmt.Sprintf("%s:%d", i.File, i.Line)
	}
	return fmt.Sprintf("%s: %s: %s: %s", loc, i.Severity, i.Field, i.Message)
}

// Count returns the number of errors and warnings.
func Count(is []Issue) (errs, warns int) {
	for _, i := range is {
		if i.Severity == Error {
			errs++
		} else {
			warns++
		}
	}
	return
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-_]*$`)

// Validate checks a template file or a directory tree (.yaml/.yml) and reports every
// issue found. Duplicate template ids across files are reported too.
func Validate(path string) []Issue {
	st, err := os.Stat(path)
	if err != nil {
		return []Issue{{File: path, Field: "(file)", Message: err.Error(), Severity: Error}}
	}
	var files []string
	if st.IsDir() {
		_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != path && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if ext := strings.ToLower(filepath.Ext(p)); ext == ".yaml" || ext == ".yml" {
				files = append(files, p)
			}
			return nil
		})
		sort.Strings(files)
	} else {
		files = []string{path}
	}
	var out []Issue
	ids := map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			out = append(out, Issue{File: f, Field: "(file)", Message: err.Error(), Severity: Error})
			continue
		}
		is, id := validate(data, f)
		out = append(out, is...)
		if id != "" {
			if prev, dup := ids[id]; dup {
				out = append(out, Issue{File: f, Line: lineOf(data, path_{"id"}), Field: "id", Severity: Error,
					Message: fmt.Sprintf("duplicate template id %q (also in %s)", id, prev)})
			} else {
				ids[id] = f
			}
		}
	}
	return out
}

// ValidateData checks one template's bytes; file is only used to label issues.
func ValidateData(data []byte, file string) []Issue {
	is, _ := validate(data, file)
	return is
}

type path_ []any

func (p path_) String() string {
	var b strings.Builder
	for i, s := range p {
		switch x := s.(type) {
		case int:
			fmt.Fprintf(&b, "[%d]", x)
		default:
			if i > 0 {
				b.WriteByte('.')
			}
			fmt.Fprint(&b, x)
		}
	}
	return b.String()
}

func (p path_) with(s ...any) path_ { return append(append(path_{}, p...), s...) }

type checker struct {
	curKey      string
	destructive bool
	file        string
	data        []byte
	ents        []ent
	issues      []Issue
}

func (c *checker) add(level string, p path_, format string, a ...any) {
	field := p.String()
	if field == "" {
		field = "(root)"
	}
	c.issues = append(c.issues, Issue{File: c.file, Line: locate(c.ents, p), Field: field, Message: fmt.Sprintf(format, a...), Severity: level})
}
func (c *checker) err(p path_, f string, a ...any)  { c.add(Error, p, f, a...) }
func (c *checker) warn(p path_, f string, a ...any) { c.add(Warning, p, f, a...) }

func validate(data []byte, file string) ([]Issue, string) {
	c := &checker{file: file, data: data, ents: scanEntries(string(data))}
	v, err := yaml.Unmarshal(data)
	if err != nil {
		line := 0
		var ye *yaml.Error
		if errors.As(err, &ye) {
			line = ye.Line
		}
		return []Issue{{File: file, Line: line, Field: "(yaml)", Message: err.Error(), Severity: Error}}, ""
	}
	root, ok := v.(map[string]any)
	if !ok {
		return []Issue{{File: file, Field: "(root)", Message: "template must be a YAML mapping", Severity: Error}}, ""
	}
	id := c.checkRoot(root)
	sort.SliceStable(c.issues, func(i, j int) bool { return c.issues[i].Line < c.issues[j].Line })
	return c.issues, id
}

// ---------- value helpers ----------

func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int, float64, bool:
		return fmt.Sprint(x), true
	}
	return "", false
}

// strList accepts a scalar or a list of scalars.
func strList(v any) ([]string, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case []any:
		var out []string
		for _, e := range x {
			s, ok := scalarStr(e)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		s, ok := scalarStr(v)
		if !ok {
			return nil, false
		}
		return []string{s}, true
	}
}

func intList(v any) ([]int, bool) {
	var raw []any
	switch x := v.(type) {
	case []any:
		raw = x
	case nil:
		return nil, true
	default:
		raw = []any{v}
	}
	var out []int
	for _, e := range raw {
		n, ok := e.(int)
		if !ok {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func asList(v any) ([]any, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case []any:
		return x, true
	}
	return nil, false
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func unknownKeys(c *checker, m map[string]any, p path_, known ...string) {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		if !has(known, k) {
			c.warn(p.with(k), "unknown key %q (ignored)", k)
		}
	}
}

// ---------- template checks ----------

var (
	topKnown     = []string{"id", "info", "http", "requests", "dns", "network", "tcp", "ssl", "variables", "destructive"}
	unsupported  = []string{"file", "headless", "code", "javascript", "workflow", "workflows", "flow", "websocket", "whois", "self-contained", "stop-at-first-match", "signature"}
	httpMethods  = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT"}
	safeMethods  = []string{"GET", "HEAD", "POST", "OPTIONS"}
	dnsTypes     = []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS"}
	matcherTypes = []string{"word", "regex", "status", "size", "dsl", "binary"}
	extTypes     = []string{"regex", "kval", "json", "dsl"}
	attackTypes  = []string{"batteringram", "pitchfork", "clusterbomb"}
	tlsVers      = []string{"tls10", "tls11", "tls12", "tls13"}
)

func (c *checker) checkRoot(m map[string]any) string {
	root := path_{}
	id := ""
	switch v := m["id"].(type) {
	case nil:
		c.err(root.with("id"), "id is required")
	default:
		s, ok := scalarStr(v)
		id = s
		switch {
		case !ok || s == "":
			c.err(root.with("id"), "id must be a non-empty string")
		case !idRe.MatchString(s):
			c.err(root.with("id"), "id %q must match ^[a-z0-9][a-z0-9-_]*$", s)
		}
	}
	c.checkInfo(m)
	if d, ok := m["destructive"]; ok {
		b, isBool := d.(bool)
		c.destructive = b
		if !isBool {
			c.err(root.with("destructive"), "destructive must be true or false")
		}
	}
	if vm, ok := m["variables"]; ok {
		if _, isMap := vm.(map[string]any); !isMap && vm != nil {
			c.err(root.with("variables"), "variables must be a mapping")
		}
	}
	blocks := 0
	protos := []struct {
		keys []string
		fn   func(i int, b map[string]any)
	}{
		{[]string{"http", "requests"}, func(i int, b map[string]any) { c.checkHTTP(i, b) }},
		{[]string{"dns"}, func(i int, b map[string]any) { c.checkDNS(i, b) }},
		{[]string{"network", "tcp"}, func(i int, b map[string]any) { c.checkNetwork(i, b) }},
		{[]string{"ssl"}, func(i int, b map[string]any) { c.checkSSL(i, b) }},
	}
	for _, p := range protos {
		for _, key := range p.keys {
			v, present := m[key]
			if !present {
				continue
			}
			l, ok := asList(v)
			if !ok {
				c.err(root.with(key), "%s must be a list of blocks", key)
				continue
			}
			for i, e := range l {
				b, ok := e.(map[string]any)
				if !ok {
					c.err(root.with(key, i), "%s block must be a mapping", key)
					continue
				}
				blocks++
				c.curKey = key
				p.fn(i, b)
			}
		}
	}
	if blocks == 0 {
		c.err(root, "at least one protocol block (http, dns, network, ssl) is required")
	}
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		switch {
		case has(topKnown, k):
		case has(unsupported, k):
			c.warn(root.with(k), "%q is not supported by Vigil (ignored)", k)
		default:
			c.warn(root.with(k), "unknown top-level key %q", k)
		}
	}
	return id
}

func (c *checker) checkInfo(m map[string]any) {
	p := path_{"info"}
	iv, ok := m["info"]
	if !ok || iv == nil {
		c.err(p, "info is required")
		return
	}
	info, ok := iv.(map[string]any)
	if !ok {
		c.err(p, "info must be a mapping")
		return
	}
	if s, ok := scalarStr(info["name"]); !ok || strings.TrimSpace(s) == "" {
		c.err(p.with("name"), "info.name is required")
	}
	if a, ok := strList(info["author"]); !ok || len(splitAll(a)) == 0 {
		c.err(p.with("author"), "info.author is required")
	}
	if sv, present := info["severity"]; !present {
		c.err(p.with("severity"), "info.severity is required")
	} else if s, _ := scalarStr(sv); true {
		if _, err := core.ParseSeverity(s); err != nil {
			c.err(p.with("severity"), "invalid severity %q (info, low, medium, high, critical)", s)
		}
	}
	if s, _ := scalarStr(info["description"]); strings.TrimSpace(s) == "" {
		c.warn(p.with("description"), "info.description is recommended")
	}
	for _, k := range []string{"tags", "reference"} {
		if v, present := info[k]; present {
			if _, ok := strList(v); !ok {
				c.err(p.with(k), "info.%s must be a string or a list of strings", k)
			}
		}
	}
	if cl, ok := info["classification"]; ok && cl != nil {
		if _, isMap := cl.(map[string]any); !isMap {
			c.err(p.with("classification"), "info.classification must be a mapping")
		}
	}
	if md, ok := info["metadata"]; ok && md != nil {
		if _, isMap := md.(map[string]any); !isMap {
			c.err(p.with("metadata"), "info.metadata must be a mapping")
		}
	}
}

func splitAll(in []string) []string {
	var out []string
	for _, s := range in {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func (c *checker) base(i int) path_ { return path_{c.curKey, i} }

func (c *checker) checkHTTP(i int, b map[string]any) {
	p := c.base(i)
	unknownKeys(c, b, p, "id", "name", "method", "path", "raw", "headers", "body", "redirects", "host-redirects", "max-redirects",
		"stop-at-first-match", "payloads", "attack", "unsafe", "matchers-condition", "matchers", "extractors")
	method := "GET"
	if mv, ok := b["method"]; ok {
		s, _ := scalarStr(mv)
		method = strings.ToUpper(strings.TrimSpace(s))
		if !has(httpMethods, method) {
			c.err(p.with("method"), "invalid HTTP method %q", s)
		}
	}
	// method safety is enforced per request by the engine; flag it here when it is static
	if has(httpMethods, method) && !has(safeMethods, method) && !c.destructive {
		c.warn(p.with("method"), "method %s needs destructive: true (and -include-intrusive at run time)", method)
	}
	paths, okp := strList(b["path"])
	raws, okr := strList(b["raw"])
	if _, present := b["path"]; present && !okp {
		c.err(p.with("path"), "path must be a string or a list of strings")
	}
	if _, present := b["raw"]; present && !okr {
		c.err(p.with("raw"), "raw must be a string or a list of strings")
	}
	if len(paths) == 0 && len(raws) == 0 {
		c.err(p, "http block needs path or raw")
	}
	if len(paths) > 0 && len(raws) > 0 {
		c.warn(p, "path and raw are both set; both are executed")
	}
	for j, r := range raws {
		first := ""
		for _, l := range strings.Split(strings.ReplaceAll(r, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(l) != "" {
				first = l
				break
			}
		}
		if len(strings.Fields(first)) < 2 {
			c.err(p.with("raw", j), "raw request must start with \"METHOD PATH\"")
		}
	}
	if h, ok := b["headers"]; ok && h != nil {
		if _, isMap := h.(map[string]any); !isMap {
			c.err(p.with("headers"), "headers must be a mapping")
		}
	}
	if u, ok := b["unsafe"].(bool); ok && u {
		c.err(p.with("unsafe"), "unsafe requests are not supported")
	}
	for _, k := range []string{"redirects", "host-redirects", "stop-at-first-match"} {
		if v, ok := b[k]; ok {
			if _, isBool := v.(bool); !isBool {
				c.err(p.with(k), "%s must be true or false", k)
			}
		}
	}
	if v, ok := b["max-redirects"]; ok {
		if n, isInt := v.(int); !isInt || n < 0 || n > 20 {
			c.err(p.with("max-redirects"), "max-redirects must be an integer between 0 and 20")
		}
	}
	attack, _ := scalarStr(b["attack"])
	attack = strings.ToLower(attack)
	if attack != "" && !has(attackTypes, attack) {
		c.err(p.with("attack"), "invalid attack %q (batteringram, pitchfork, clusterbomb)", attack)
	}
	if pv, ok := b["payloads"]; ok && pv != nil {
		pm, isMap := pv.(map[string]any)
		if !isMap {
			c.err(p.with("payloads"), "payloads must be a mapping of name -> list")
		} else {
			total := 1
			for k, v := range pm {
				l, ok := strList(v)
				if !ok || len(l) == 0 {
					c.err(p.with("payloads", k), "payload %q must be a non-empty list of strings", k)
					continue
				}
				total *= len(l)
			}
			if attack == "clusterbomb" && total > 1000 {
				c.err(p.with("payloads"), "clusterbomb expands to %d requests (max 1000)", total)
			}
			if attack == "" && len(pm) > 1 {
				c.warn(p.with("attack"), "multiple payload sets without attack: batteringram is used")
			}
		}
	} else if attack != "" {
		c.warn(p.with("attack"), "attack is set but there are no payloads")
	}
	c.checkOperators(p, b)
}

func (c *checker) checkOperators(p path_, b map[string]any) {
	if v, ok := b["matchers-condition"]; ok {
		s, _ := scalarStr(v)
		if s = strings.ToLower(s); s != "and" && s != "or" {
			c.err(p.with("matchers-condition"), "matchers-condition must be \"and\" or \"or\", got %q", s)
		}
	}
	ml, okm := asList(b["matchers"])
	if !okm {
		c.err(p.with("matchers"), "matchers must be a list")
	}
	el, oke := asList(b["extractors"])
	if !oke {
		c.err(p.with("extractors"), "extractors must be a list")
	}
	if len(ml) == 0 && len(el) == 0 && okm && oke {
		c.warn(p, "block has neither matchers nor extractors and can never report a finding")
	}
	for i, e := range ml {
		mm, ok := e.(map[string]any)
		if !ok {
			c.err(p.with("matchers", i), "matcher must be a mapping")
			continue
		}
		c.checkMatcher(p.with("matchers", i), mm)
	}
	for i, e := range el {
		em, ok := e.(map[string]any)
		if !ok {
			c.err(p.with("extractors", i), "extractor must be a mapping")
			continue
		}
		c.checkExtractor(p.with("extractors", i), em)
	}
}

var exprVar = regexp.MustCompile(`\{\{[^}]*\}\}`)

func (c *checker) checkMatcher(p path_, m map[string]any) {
	unknownKeys(c, m, p, "type", "name", "part", "words", "regex", "status", "size", "dsl", "binary", "condition", "negative", "internal", "case-insensitive")
	t, _ := scalarStr(m["type"])
	t = strings.ToLower(t)
	if t == "" {
		c.err(p.with("type"), "matcher type is required")
		return
	}
	if !has(matcherTypes, t) {
		c.err(p.with("type"), "invalid matcher type %q (%s)", t, strings.Join(matcherTypes, ", "))
		return
	}
	if v, ok := m["condition"]; ok {
		s, _ := scalarStr(v)
		if s = strings.ToLower(s); s != "and" && s != "or" {
			c.err(p.with("condition"), "condition must be \"and\" or \"or\", got %q", s)
		}
	}
	for _, k := range []string{"negative", "internal", "case-insensitive"} {
		if v, ok := m[k]; ok {
			if _, isBool := v.(bool); !isBool {
				c.err(p.with(k), "%s must be true or false", k)
			}
		}
	}
	for _, k := range matcherTypes {
		if k != t {
			if _, ok := m[k]; ok {
				c.warn(p.with(k), "field %q is ignored by a %s matcher", k, t)
			}
		}
	}
	need := func(field string) ([]string, bool) {
		l, ok := strList(m[field])
		if !ok || len(l) == 0 {
			c.err(p.with(field), "%s matcher needs a non-empty %q list", t, field)
			return nil, false
		}
		return l, true
	}
	switch t {
	case "word":
		if l, ok := need("words"); ok {
			for i, w := range l {
				if w == "" {
					c.err(p.with("words", i), "empty word matches everything")
				}
			}
		}
	case "regex":
		ci, _ := m["case-insensitive"].(bool)
		if l, ok := need("regex"); ok {
			for i, r := range l {
				if ci {
					r = "(?i)" + r
				}
				if _, err := regexp.Compile(r); err != nil {
					c.err(p.with("regex", i), "invalid regex %q: %v", r, err)
				}
			}
		}
	case "status":
		l, ok := intList(m["status"])
		if !ok || len(l) == 0 {
			c.err(p.with("status"), "status matcher needs a non-empty list of integers")
		}
		for i, s := range l {
			if s < 100 || s > 599 {
				c.err(p.with("status", i), "status code %d out of range 100-599", s)
			}
		}
	case "size":
		l, ok := intList(m["size"])
		if !ok || len(l) == 0 {
			c.err(p.with("size"), "size matcher needs a non-empty list of integers")
		}
		for i, s := range l {
			if s < 0 {
				c.err(p.with("size", i), "size must not be negative")
			}
		}
	case "dsl":
		if l, ok := need("dsl"); ok {
			for i, s := range l {
				c.checkDSL(p.with("dsl", i), s)
			}
		}
	case "binary":
		if l, ok := need("binary"); ok {
			for i, h := range l {
				h2 := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(h), " ", ""), "0x")
				if h2 == "" || len(h2)%2 != 0 || !isHex(h2) {
					c.err(p.with("binary", i), "binary value %q is not valid hex", h)
				}
			}
		}
	}
}

func isHex(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

func (c *checker) checkDSL(p path_, expr string) {
	if _, err := dsl.Parse(expr); err != nil {
		c.err(p, "%v", err)
	}
}

func (c *checker) checkExtractor(p path_, m map[string]any) {
	unknownKeys(c, m, p, "type", "name", "part", "regex", "group", "kval", "json", "dsl", "internal")
	t, _ := scalarStr(m["type"])
	t = strings.ToLower(t)
	if t == "" {
		c.err(p.with("type"), "extractor type is required")
		return
	}
	if !has(extTypes, t) {
		c.err(p.with("type"), "invalid extractor type %q (%s)", t, strings.Join(extTypes, ", "))
		return
	}
	if in, ok := m["internal"].(bool); ok && in {
		if n, _ := scalarStr(m["name"]); n == "" {
			c.warn(p.with("internal"), "internal extractor without a name cannot be referenced by later requests")
		}
	}
	need := func(field string) ([]string, bool) {
		l, ok := strList(m[field])
		if !ok || len(l) == 0 {
			c.err(p.with(field), "%s extractor needs a non-empty %q list", t, field)
			return nil, false
		}
		return l, true
	}
	switch t {
	case "regex":
		l, ok := need("regex")
		g := 0
		if gv, present := m["group"]; present {
			n, isInt := gv.(int)
			if !isInt || n < 0 {
				c.err(p.with("group"), "group must be a non-negative integer")
			} else {
				g = n
			}
		}
		if ok {
			for i, r := range l {
				re, err := regexp.Compile(r)
				if err != nil {
					c.err(p.with("regex", i), "invalid regex %q: %v", r, err)
					continue
				}
				if g > re.NumSubexp() {
					c.err(p.with("group"), "group %d but regex %q has only %d capture group(s)", g, r, re.NumSubexp())
				}
			}
		}
	case "kval":
		need("kval")
	case "json":
		if l, ok := need("json"); ok {
			for i, s := range l {
				if _, err := dsl.ParseJSONPath(s); err != nil {
					c.err(p.with("json", i), "%v", err)
				}
			}
		}
	case "dsl":
		if l, ok := need("dsl"); ok {
			for i, s := range l {
				c.checkDSL(p.with("dsl", i), s)
			}
		}
	}
}

func (c *checker) checkDNS(i int, b map[string]any) {
	p := c.base(i)
	unknownKeys(c, b, p, "id", "name", "type", "class", "retries", "recursion", "matchers-condition", "matchers", "extractors")
	t, _ := scalarStr(b["type"])
	if t == "" {
		c.err(p.with("type"), "dns type is required (%s)", strings.Join(dnsTypes, ", "))
	} else if strings.EqualFold(t, "CAA") {
		c.warn(p.with("type"), "dns type CAA is unsupported (stdlib resolver cannot query it); the engine skips this block")
	} else if !has(dnsTypes, strings.ToUpper(t)) {
		c.err(p.with("type"), "unsupported dns type %q (%s)", t, strings.Join(dnsTypes, ", "))
	}
	if s, _ := scalarStr(b["name"]); b["name"] != nil && strings.TrimSpace(s) == "" {
		c.err(p.with("name"), "dns name must not be empty")
	}
	if v, ok := b["class"]; ok {
		if s, _ := scalarStr(v); strings.ToUpper(s) != "IN" {
			c.err(p.with("class"), "only class IN is supported")
		}
	}
	c.checkOperators(p, b)
}

func (c *checker) checkNetwork(i int, b map[string]any) {
	p := c.base(i)
	unknownKeys(c, b, p, "id", "host", "address", "port", "inputs", "read-size", "matchers-condition", "matchers", "extractors")
	hosts, ok1 := strList(b["host"])
	addrs, ok2 := strList(b["address"])
	if !ok1 || !ok2 || len(hosts)+len(addrs) == 0 {
		c.err(p.with("host"), "network block needs host (e.g. \"{{Hostname}}\" or \"{{Host}}:{{Port}}\")")
	}
	if v, ok := b["read-size"]; ok {
		if n, isInt := v.(int); !isInt || n < 1 || n > 1<<20 {
			c.err(p.with("read-size"), "read-size must be an integer between 1 and 1048576")
		}
	}
	if il, ok := b["inputs"]; ok && il != nil {
		l, isList := il.([]any)
		if !isList {
			c.err(p.with("inputs"), "inputs must be a list")
		}
		for j, e := range l {
			ip := p.with("inputs", j)
			m, ok := e.(map[string]any)
			if !ok {
				c.err(ip, "input must be a mapping")
				continue
			}
			unknownKeys(c, m, ip, "data", "type", "read", "name")
			typ, _ := scalarStr(m["type"])
			data, _ := scalarStr(m["data"])
			switch strings.ToLower(typ) {
			case "", "text":
			case "hex":
				d := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(data), " ", ""), "0x")
				if !strings.Contains(d, "{{") && (len(d)%2 != 0 || !isHex(d)) {
					c.err(ip.with("data"), "hex input %q is not valid hex", data)
				}
			default:
				c.err(ip.with("type"), "invalid input type %q (text, hex)", typ)
			}
			if rv, ok := m["read"]; ok {
				if n, isInt := rv.(int); !isInt || n < 0 {
					c.err(ip.with("read"), "read must be a non-negative integer")
				}
			}
		}
	}
	c.checkOperators(p, b)
}

func (c *checker) checkSSL(i int, b map[string]any) {
	p := c.base(i)
	unknownKeys(c, b, p, "id", "address", "min_version", "max_version", "matchers-condition", "matchers", "extractors")
	for _, k := range []string{"min_version", "max_version"} {
		if v, ok := b[k]; ok {
			if s, _ := scalarStr(v); !has(tlsVers, strings.ToLower(s)) {
				c.err(p.with(k), "invalid %s %q (tls10, tls11, tls12, tls13)", k, s)
			}
		}
	}
	c.checkOperators(p, b)
}
