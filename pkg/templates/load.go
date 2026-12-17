package templates

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/atg06/vigil/internal/yaml"
	"github.com/atg06/vigil/pkg/core"
)

// Filter selects which templates are kept by Load.
type Filter struct {
	Severities       []core.Severity // empty = all
	Tags             []string        // keep templates having ANY of these tags
	ExcludeTags      []string        // drop templates having ANY of these tags
	IDs              []string        // keep only these ids (empty = all)
	IncludeIntrusive bool            // destructive / "intrusive"-tagged templates are dropped unless true
}

// Match reports whether t passes the filter (t must be compiled).
func (f Filter) Match(t *Template) bool {
	if len(f.Severities) > 0 {
		ok := false
		for _, s := range f.Severities {
			if s == t.Severity() {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(f.IDs) > 0 {
		ok := false
		for _, id := range f.IDs {
			if strings.EqualFold(strings.TrimSpace(id), t.ID) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(f.Tags) > 0 {
		ok := false
		for _, tg := range f.Tags {
			if t.HasTag(tg) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for _, tg := range f.ExcludeTags {
		if t.HasTag(tg) {
			return false
		}
	}
	if !f.IncludeIntrusive && t.Intrusive() {
		return false
	}
	return true
}

// LoadResult is the outcome of Load.
type LoadResult struct {
	Templates []*Template
	Errors    []error // unreadable/invalid/duplicate templates (they are skipped)
	Files     int     // yaml files seen
	Filtered  int     // dropped by the filter
	Intrusive int     // of Filtered: dropped only because they are intrusive
}

// Parse decodes and compiles one template from YAML bytes.
func Parse(data []byte, path string) (*Template, error) {
	t := &Template{}
	if err := yaml.Decode(data, t); err != nil {
		return nil, err
	}
	t.Path = path
	if t.ID == "" {
		return nil, fmt.Errorf("missing template id")
	}
	if err := t.Compile(); err != nil {
		return nil, err
	}
	return t, nil
}

// LoadFile reads one template file (no filtering).
func LoadFile(path string) (*Template, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	t, err := Parse(b, path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// Files expands files and directories (recursive .yaml/.yml) into a sorted file list.
func Files(paths []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			add(p)
			continue
		}
		var found []string
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != p && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext == ".yaml" || ext == ".yml" {
				found = append(found, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(found)
		for _, f := range found {
			add(f)
		}
	}
	return out, nil
}

// Load reads templates from files/directories, applies the filter and enforces id uniqueness.
// Broken templates never abort the load: they are reported in Errors.
func Load(paths []string, f Filter) *LoadResult {
	res := &LoadResult{}
	files, err := Files(paths)
	if err != nil {
		res.Errors = append(res.Errors, err)
		return res
	}
	ids := map[string]string{}
	for _, file := range files {
		res.Files++
		t, err := LoadFile(file)
		if err != nil {
			res.Errors = append(res.Errors, err)
			continue
		}
		if prev, dup := ids[t.ID]; dup {
			res.Errors = append(res.Errors, fmt.Errorf("%s: duplicate template id %q (first defined in %s)", file, t.ID, prev))
			continue
		}
		ids[t.ID] = file
		if !f.Match(t) {
			res.Filtered++
			g := f
			g.IncludeIntrusive = true
			if !f.IncludeIntrusive && t.Intrusive() && g.Match(t) {
				res.Intrusive++
			}
			continue
		}
		res.Templates = append(res.Templates, t)
	}
	return res
}

// ParseSeverities parses a comma separated severity list ("high,critical").
func ParseSeverities(s string) ([]core.Severity, error) {
	var out []core.Severity
	for _, p := range splitList([]string{s}) {
		v, err := core.ParseSeverity(p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// LoadFS loads templates from an fs.FS (for example the embedded library in
// package templatesfs), applying the same filter and uniqueness rules as Load.
// Broken templates never abort the load: they are reported in Errors. OZ-016
func LoadFS(fsys fs.FS, f Filter) *LoadResult {
	res := &LoadResult{}
	var files []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(path.Ext(p)); ext == ".yaml" || ext == ".yml" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		res.Errors = append(res.Errors, err)
		return res
	}
	sort.Strings(files)
	ids := map[string]string{}
	for _, file := range files {
		res.Files++
		b, err := fs.ReadFile(fsys, file)
		if err != nil {
			res.Errors = append(res.Errors, err)
			continue
		}
		t, err := Parse(b, "embedded:"+file)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Errorf("%s: %w", file, err))
			continue
		}
		if prev, dup := ids[t.ID]; dup {
			res.Errors = append(res.Errors, fmt.Errorf("%s: duplicate template id %q (first defined in %s)", file, t.ID, prev))
			continue
		}
		ids[t.ID] = file
		if !f.Match(t) {
			res.Filtered++
			g := f
			g.IncludeIntrusive = true
			if !f.IncludeIntrusive && t.Intrusive() && g.Match(t) {
				res.Intrusive++
			}
			continue
		}
		res.Templates = append(res.Templates, t)
	}
	return res
}
