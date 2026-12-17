package dsl

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// JSONStep is one step of a jq-subset path: field access, index or iteration.
type JSONStep struct {
	Field   string
	Index   int
	Iter    bool
	IsIndex bool
}

// ParseJSONPath parses the jq subset `.a.b[0].c`, `.a[]`, `.["key"]`, `.[0]`, `.`.
func ParseJSONPath(p string) ([]JSONStep, error) {
	p = strings.TrimSpace(p)
	if p == "" || p[0] != '.' {
		return nil, fmt.Errorf("json path must start with '.': %q", p)
	}
	var steps []JSONStep
	i := 0
	for i < len(p) {
		switch p[i] {
		case '.':
			i++
			j := i
			for j < len(p) && p[j] != '.' && p[j] != '[' {
				j++
			}
			if j > i {
				name := p[i:j]
				for _, c := range name {
					if !(c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
						return nil, fmt.Errorf("invalid character %q in json path %q", c, p)
					}
				}
				steps = append(steps, JSONStep{Field: name})
			} else if i < len(p) && p[i] == '.' {
				return nil, fmt.Errorf("empty field in json path %q", p)
			} else if i >= len(p) && len(steps) > 0 {
				return nil, fmt.Errorf("trailing '.' in json path %q", p)
			}
			i = j
		case '[':
			end := strings.IndexByte(p[i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("missing ']' in json path %q", p)
			}
			in := strings.TrimSpace(p[i+1 : i+end])
			i += end + 1
			switch {
			case in == "":
				steps = append(steps, JSONStep{Iter: true})
			case in[0] == '"' || in[0] == '\'':
				if len(in) < 2 || in[len(in)-1] != in[0] {
					return nil, fmt.Errorf("unterminated key in json path %q", p)
				}
				steps = append(steps, JSONStep{Field: in[1 : len(in)-1]})
			default:
				n, err := strconv.Atoi(in)
				if err != nil {
					return nil, fmt.Errorf("invalid index %q in json path", in)
				}
				steps = append(steps, JSONStep{Index: n, IsIndex: true})
			}
		default:
			return nil, fmt.Errorf("unexpected %q in json path %q", string(p[i]), p)
		}
	}
	return steps, nil
}

// QueryJSON runs a parsed path over decoded JSON and returns the text of every result.
func QueryJSON(root any, steps []JSONStep) []string {
	cur := []any{root}
	for _, st := range steps {
		var next []any
		for _, v := range cur {
			switch {
			case st.Iter:
				switch x := v.(type) {
				case []any:
					next = append(next, x...)
				case map[string]any:
					keys := make([]string, 0, len(x))
					for k := range x {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						next = append(next, x[k])
					}
				}
			case st.IsIndex:
				if x, ok := v.([]any); ok {
					i := st.Index
					if i < 0 {
						i += len(x)
					}
					if i >= 0 && i < len(x) {
						next = append(next, x[i])
					}
				}
			default:
				if x, ok := v.(map[string]any); ok {
					if e, ok := x[st.Field]; ok {
						next = append(next, e)
					}
				}
			}
		}
		cur = next
	}
	var out []string
	for _, v := range cur {
		if v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case float64:
			out = append(out, Format(x))
		case bool:
			out = append(out, strconv.FormatBool(x))
		default:
			b, _ := json.Marshal(x)
			out = append(out, string(b))
		}
	}
	return out
}

// ExtractJSON decodes data and queries path; invalid JSON yields nil.
func ExtractJSON(data []byte, path string) ([]string, error) {
	steps, err := ParseJSONPath(path)
	if err != nil {
		return nil, err
	}
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, nil
	}
	return QueryJSON(root, steps), nil
}
