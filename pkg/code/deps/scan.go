// Package deps matches project dependencies against a local OSV database. OZ-013
package deps

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
)

// Stats summarises a dependency scan.
type Stats struct {
	Files      int
	Packages   int
	Vulnerable int // distinct vulnerable packages
	Findings   int
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "target": true}

// Collect finds and parses every supported lock/manifest file under root.
func Collect(ctx context.Context, root string) ([]Package, int, error) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, 0, err
	}
	var files []string
	if !st.IsDir() {
		files = []string{root}
	} else {
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if _, ok := supported[strings.ToLower(d.Name())]; ok {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	base := root
	if !st.IsDir() {
		base = filepath.Dir(root)
	}
	var all []Package
	n := 0
	for _, f := range files {
		ps, err := ParseFile(f)
		if err != nil {
			return all, n, fmt.Errorf("%s: %w", f, err)
		}
		n++
		rel, _ := filepath.Rel(base, f)
		for i := range ps {
			ps[i].File = filepath.ToSlash(rel)
		}
		all = append(all, ps...)
	}
	return all, n, nil
}

// Scan parses root and emits one finding per (package, vulnerability).
// A nil db yields no findings (inventory only).
func Scan(ctx context.Context, root string, db *DB, sink core.Sink) (*Stats, error) {
	pkgs, files, err := Collect(ctx, root)
	st := &Stats{Files: files, Packages: len(pkgs)}
	if err != nil {
		return st, err
	}
	vuln := map[string]bool{}
	for _, p := range pkgs {
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		for _, m := range db.Lookup(p.Ecosystem, p.Name, p.Version) {
			st.Findings++
			vuln[p.Ecosystem+p.Name+p.Version] = true
			sink.Emit(toFinding(root, p, m))
		}
	}
	st.Vulnerable = len(vuln)
	return st, nil
}

func toFinding(root string, p Package, m Match) core.Finding {
	r := m.Record
	name := r.Summary
	if name == "" {
		name = r.ID + " in " + p.Name
	}
	rem := i18n.T("code.deps.nofix")
	if len(m.Fixed) > 0 {
		rem = i18n.T("code.deps.fix", p.Name, strings.Join(m.Fixed, " / "))
	}
	var refs []string
	for _, a := range r.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+a)
		}
	}
	for _, x := range r.Refs {
		if x.URL != "" {
			refs = append(refs, x.URL)
		}
	}
	desc := i18n.T("code.deps.desc", p.Name, p.Version, r.ID)
	if r.Details != "" {
		d := strings.TrimSpace(r.Details)
		if len(d) > 500 {
			d = d[:500] + "…"
		}
		desc += " " + d
	}
	meta := map[string]string{
		"ecosystem": p.Ecosystem, "package": p.Name, "version": p.Version, "file": p.File,
	}
	if len(r.Aliases) > 0 {
		meta["aliases"] = strings.Join(r.Aliases, ",")
	}
	if len(m.Fixed) > 0 {
		meta["fixed"] = strings.Join(m.Fixed, ",")
	}
	return core.Finding{
		ID:          r.ID,
		Name:        name,
		Module:      "deps",
		Severity:    SeverityOf(r),
		Target:      root,
		Matched:     fmt.Sprintf("%s:%s@%s", p.File, p.Name, p.Version),
		Description: desc,
		Remediation: rem,
		Evidence:    core.TruncateEvidence(fmt.Sprintf("%s %s@%s (%s)", p.Ecosystem, p.Name, p.Version, p.File)),
		Tags:        []string{"dependency", "osv", strings.ToLower(p.Ecosystem)},
		References:  refs,
		Meta:        meta,
		Timestamp:   time.Now().UTC(),
	}
}
