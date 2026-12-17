package secrets

// OZ-012: .vigilignore (gitignore-like glob) matcher.

import (
	"bufio"
	"os"
	"regexp"
	"strings"
)

type ignoreRule struct {
	re      *regexp.Regexp
	negate  bool
	dirOnly bool
}

// Ignore is a compiled list of gitignore-style patterns.
type Ignore struct{ rules []ignoreRule }

// LoadIgnore reads a pattern file; a missing file yields an empty matcher.
func LoadIgnore(path string) *Ignore {
	ig := &Ignore{}
	f, err := os.Open(path)
	if err != nil {
		return ig
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ig.Add(sc.Text())
	}
	return ig
}

// Add compiles one pattern line (comments and blanks are ignored).
func (ig *Ignore) Add(line string) {
	line = strings.TrimRight(strings.TrimSpace(line), "\r")
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	r := ignoreRule{}
	if strings.HasPrefix(line, "!") {
		r.negate = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = strings.TrimRight(line, "/")
	}
	anchored := strings.HasPrefix(line, "/") || strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	if line == "" {
		return
	}
	var sb strings.Builder
	if anchored {
		sb.WriteString("^")
	} else {
		sb.WriteString("^(?:.*/)?")
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch c {
		case '*':
			if i+1 < len(line) && line[i+1] == '*' {
				i++
				if i+1 < len(line) && line[i+1] == '/' {
					i++
					sb.WriteString("(?:.*/)?")
				} else {
					sb.WriteString(".*")
				}
			} else {
				sb.WriteString("[^/]*")
			}
		case '?':
			sb.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '\\':
			sb.WriteString(`\` + string(c))
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteString("(?:/.*)?$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return
	}
	r.re = re
	ig.rules = append(ig.rules, r)
}

// Match reports whether the slash-separated relative path is ignored.
func (ig *Ignore) Match(rel string, isDir bool) bool {
	if ig == nil {
		return false
	}
	ignored := false
	for _, r := range ig.rules {
		if r.dirOnly && !isDir {
			// a dir-only pattern can still match a parent of the file
			if !matchesParent(r.re, rel) {
				continue
			}
		} else if !r.re.MatchString(rel) {
			continue
		}
		ignored = !r.negate
	}
	return ignored
}

func matchesParent(re *regexp.Regexp, rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if re.MatchString(strings.Join(parts[:i], "/")) {
			return true
		}
	}
	return false
}
