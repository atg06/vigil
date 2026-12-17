package lint

import "strings"

// ent is a virtual YAML entry used to map a field path back to a source line.
type ent struct {
	line   int
	indent int
	text   string
	dash   bool
}

// scanEntries splits source lines into entries; "- key: v" becomes a dash entry
// followed by a "key: v" entry at the nested indent.
func scanEntries(src string) []ent {
	var out []ent
	for n, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		t := strings.TrimLeft(raw, " ")
		if t == "" || strings.HasPrefix(t, "#") || t == "---" {
			continue
		}
		indent := len(raw) - len(t)
		for t == "-" || strings.HasPrefix(t, "- ") {
			out = append(out, ent{line: n + 1, indent: indent, text: "-", dash: true})
			rest := strings.TrimLeft(t[1:], " ")
			indent += len(t) - len(rest)
			t = rest
		}
		if t != "" {
			out = append(out, ent{line: n + 1, indent: indent, text: strings.TrimRight(t, " ")})
		}
	}
	return out
}

func keyMatches(text, key string) bool {
	for _, q := range []string{"", `"`, `'`} {
		if strings.HasPrefix(text, q+key+q+":") {
			return true
		}
	}
	return false
}

// locate returns the 1-based line of the deepest part of p that exists (0 if none).
func locate(ents []ent, p path_) int {
	region := ents
	line := 0
	for _, seg := range p {
		if len(region) == 0 {
			return line
		}
		switch s := seg.(type) {
		case string:
			minI := -1
			for _, e := range region {
				if !e.dash && (minI < 0 || e.indent < minI) {
					minI = e.indent
				}
			}
			found := -1
			for i, e := range region {
				if !e.dash && e.indent == minI && keyMatches(e.text, s) {
					found = i
					break
				}
			}
			if found < 0 {
				return line
			}
			e := region[found]
			line = e.line
			end := len(region)
			for i := found + 1; i < len(region); i++ {
				x := region[i]
				if x.indent < e.indent || (x.indent == e.indent && !x.dash) {
					end = i
					break
				}
			}
			region = region[found+1 : end]
		case int:
			minD := -1
			for _, e := range region {
				if e.dash && (minD < 0 || e.indent < minD) {
					minD = e.indent
				}
			}
			found, count := -1, 0
			for i, e := range region {
				if e.dash && e.indent == minD {
					if count == s {
						found = i
						break
					}
					count++
				}
			}
			if found < 0 {
				return line
			}
			d := region[found]
			line = d.line
			end := len(region)
			for i := found + 1; i < len(region); i++ {
				if region[i].indent <= d.indent {
					end = i
					break
				}
			}
			region = region[found+1 : end]
		}
	}
	return line
}

func lineOf(data []byte, p path_) int { return locate(scanEntries(string(data)), p) }
