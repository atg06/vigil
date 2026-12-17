package templates

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/atg06/vigil/pkg/templates/dsl"
)

// evalCtx is the protocol-independent view of a response used by matchers and extractors.
type evalCtx struct {
	parts       map[string]string // lowercase part name -> text
	defaultPart string
	vars        map[string]any
	kvals       map[string][]string // normalized header/cookie names -> values
}

func (c *evalCtx) part(name string) string {
	if name == "" {
		name = c.defaultPart
	}
	return c.parts[name]
}

func decodeHex(s string) ([]byte, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "")
	s = strings.TrimPrefix(s, "0x")
	return hex.DecodeString(s)
}

// normKey normalizes header names: lower case, '-' -> '_'.
func normKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_")
}

// headerKVals flattens response headers and Set-Cookie names into kval/variable form.
func headerKVals(h http.Header) map[string][]string {
	out := map[string][]string{}
	for k, vs := range h {
		nk := normKey(k)
		out[nk] = append(out[nk], vs...)
	}
	for _, sc := range h.Values("Set-Cookie") {
		if c, err := http.ParseSetCookie(sc); err == nil && c.Name != "" {
			out[normKey(c.Name)] = append(out[normKey(c.Name)], c.Value)
		}
	}
	return out
}

func (m *Matcher) words(vars map[string]any) []string {
	ws := make([]string, len(m.Words))
	for i, w := range m.Words {
		ws[i] = render(w, vars)
	}
	return ws
}

// match evaluates one matcher (negative applied) and returns evidence snippets.
func (m *Matcher) match(c *evalCtx) (bool, []string) {
	ok, snips := m.raw(c)
	if m.Negative {
		return !ok, nil
	}
	return ok, snips
}

func (m *Matcher) raw(c *evalCtx) (bool, []string) {
	and := m.Condition == "and"
	var snips []string
	// combine folds one sub-result into the running state; done reports an early verdict.
	switch m.Type {
	case "word":
		text := c.part(m.Part)
		if m.CaseInsensitive {
			text = strings.ToLower(text)
		}
		for _, w := range m.words(c.vars) {
			needle := w
			if m.CaseInsensitive {
				needle = strings.ToLower(w)
			}
			hit := strings.Contains(text, needle)
			if hit {
				snips = append(snips, w)
			}
			if hit && !and {
				return true, snips
			}
			if !hit && and {
				return false, nil
			}
		}
		return and, snips
	case "regex":
		text := c.part(m.Part)
		for _, re := range m.res {
			loc := re.FindString(text)
			hit := re.MatchString(text)
			if hit {
				snips = append(snips, loc)
			}
			if hit && !and {
				return true, snips
			}
			if !hit && and {
				return false, nil
			}
		}
		return and, snips
	case "status":
		code, err := strconv.Atoi(strings.TrimSpace(c.parts["status"]))
		if err != nil {
			return false, nil
		}
		for _, s := range m.Status {
			if s == code {
				return true, nil
			}
		}
		return false, nil
	case "size":
		n := len(c.part(m.Part))
		for _, s := range m.Size {
			if s == n {
				return true, nil
			}
		}
		return false, nil
	case "binary":
		text := c.part(m.Part)
		for _, b := range m.bins {
			hit := strings.Contains(text, string(b))
			if hit && !and {
				return true, []string{string(b)}
			}
			if !hit && and {
				return false, nil
			}
		}
		return and, nil
	case "dsl":
		for _, e := range m.exprs {
			hit, err := e.EvalBool(c.vars)
			if err != nil {
				hit = false
			}
			if hit && !and {
				return true, nil
			}
			if !hit && and {
				return false, nil
			}
		}
		return and, nil
	}
	return false, nil
}

// blockResult is the verdict of one operators block on one response.
type blockResult struct {
	matched  bool
	gateOnly bool // every matcher is internal: the block only gates later blocks
	names    []string
	snippets []string
}

func (o *Operators) evaluate(c *evalCtx) blockResult {
	var r blockResult
	if len(o.Matchers) == 0 {
		return r
	}
	and := o.MatchersCondition == "and"
	r.gateOnly = true
	all, any := true, false
	for i := range o.Matchers {
		m := &o.Matchers[i]
		if !m.Internal {
			r.gateOnly = false
		}
		ok, snips := m.match(c)
		if ok {
			any = true
			r.snippets = append(r.snippets, snips...)
			if m.Name != "" && !m.Internal {
				r.names = append(r.names, m.Name)
			}
		} else {
			all = false
			if and {
				return blockResult{gateOnly: r.gateOnly}
			}
		}
	}
	if and {
		r.matched = all
	} else {
		r.matched = any
	}
	if !r.matched {
		r.names, r.snippets = nil, nil
	}
	return r
}

type extractResult struct {
	name     string
	internal bool
	values   []string
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (x *Extractor) extract(c *evalCtx) []string {
	var out []string
	switch x.Type {
	case "regex":
		text := c.part(x.Part)
		for _, re := range x.res {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				if x.Group < len(m) {
					out = append(out, m[x.Group])
				}
			}
		}
	case "kval":
		for _, k := range x.KVal {
			out = append(out, c.kvals[normKey(k)]...)
		}
	case "json":
		var root any
		if json.Unmarshal([]byte(c.part(x.Part)), &root) != nil {
			return nil
		}
		for _, p := range x.paths {
			out = append(out, dsl.QueryJSON(root, p)...)
		}
	case "dsl":
		for _, e := range x.exprs {
			v, err := e.Eval(c.vars)
			if err != nil {
				continue
			}
			if l, ok := v.([]string); ok {
				out = append(out, l...)
			} else {
				out = append(out, dsl.Format(v))
			}
		}
	}
	return dedupe(out)
}

func (o *Operators) runExtractors(c *evalCtx) []extractResult {
	var res []extractResult
	for i := range o.Extractors {
		x := &o.Extractors[i]
		vals := x.extract(c)
		name := x.Name
		if name == "" && !x.Internal {
			name = x.Type
		}
		res = append(res, extractResult{name: name, internal: x.Internal, values: vals})
	}
	return res
}

func varValue(vals []string) any {
	if len(vals) == 1 {
		return vals[0]
	}
	return vals
}

// httpParts builds the matcher parts and DSL variables for an HTTP response.
func newHTTPCtx(status int, hdr http.Header, body []byte, raw, reqDump, finalURL, host string, contentLength int64, secs float64, base map[string]any) *evalCtx {
	var hb strings.Builder
	_ = hdr.Write(&hb)
	headers := strings.ReplaceAll(hb.String(), "\r\n", "\r\n")
	b := string(body)
	kv := headerKVals(hdr)
	parts := map[string]string{
		"body": b, "header": headers, "all_headers": headers, "all": raw, "response": raw, "raw": raw,
		"status": strconv.Itoa(status), "status_code": strconv.Itoa(status), "request": reqDump,
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	vars := copyVars(base)
	for _, k := range keys {
		v := strings.Join(kv[k], ", ")
		if _, taken := parts[k]; !taken {
			parts[k] = v
		}
		vars[k] = v
	}
	if contentLength < 0 {
		contentLength = int64(len(body))
	}
	vars["status_code"] = float64(status)
	vars["body"] = b
	vars["header"] = headers
	vars["all_headers"] = headers
	vars["content_length"] = float64(contentLength)
	vars["duration"] = secs
	vars["host"] = host
	vars["response"] = raw
	vars["raw"] = raw
	vars["url"] = finalURL
	return &evalCtx{parts: parts, defaultPart: "body", vars: vars, kvals: kv}
}
