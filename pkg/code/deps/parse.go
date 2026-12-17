package deps

// OZ-013: lock/manifest parsers.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Ecosystem names follow the OSV schema.
const (
	EcoGo        = "Go"
	EcoNPM       = "npm"
	EcoPyPI      = "PyPI"
	EcoCrates    = "crates.io"
	EcoPackagist = "Packagist"
)

// Package is one resolved dependency.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	File      string `json:"file"` // path relative to the scan root
}

// Supported lists recognised file names.
var supported = map[string]func(data []byte) ([]Package, error){
	"go.mod":            parseGoMod,
	"package-lock.json": parsePackageLock,
	"requirements.txt":  parseRequirements,
	"cargo.lock":        parseCargoLock,
	"yarn.lock":         parseYarnLock,
	"composer.lock":     parseComposerLock,
}

// ParseFile parses a single supported file by its base name.
func ParseFile(path string) ([]Package, error) {
	fn, ok := supported[strings.ToLower(filepath.Base(path))]
	if !ok {
		return nil, fmt.Errorf("unsupported file %s", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return fn(data)
}

func dedupe(ps []Package) []Package {
	seen := map[string]bool{}
	out := ps[:0]
	for _, p := range ps {
		k := p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func parseGoMod(data []byte) ([]Package, error) {
	var ps []Package
	replaces := map[string]string{} // old[@ver] -> new@ver
	inReq, inRep := false, false
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	add := func(line string) {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[1], "v") {
			ps = append(ps, Package{Ecosystem: EcoGo, Name: f[0], Version: f[1]})
		}
	}
	addRep := func(line string) {
		parts := strings.SplitN(line, "=>", 2)
		if len(parts) != 2 {
			return
		}
		l, r := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(l) >= 1 && len(r) >= 2 && strings.HasPrefix(r[1], "v") {
			replaces[l[0]] = r[0] + " " + r[1]
		}
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case line == "":
		case line == ")":
			inReq, inRep = false, false
		case strings.HasPrefix(line, "require ("):
			inReq = true
		case strings.HasPrefix(line, "replace ("):
			inRep = true
		case strings.HasPrefix(line, "require "):
			add(strings.TrimPrefix(line, "require "))
		case strings.HasPrefix(line, "replace "):
			addRep(strings.TrimPrefix(line, "replace "))
		case inReq:
			add(line)
		case inRep:
			addRep(line)
		}
	}
	for i, p := range ps {
		if r, ok := replaces[p.Name]; ok {
			f := strings.Fields(r)
			ps[i].Name, ps[i].Version = f[0], f[1]
		}
	}
	return dedupe(ps), nil
}

func parsePackageLock(data []byte) ([]Package, error) {
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]lockDep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var ps []Package
	for path, p := range doc.Packages {
		if path == "" || p.Version == "" || p.Link {
			continue
		}
		name := p.Name
		if i := strings.LastIndex(path, "node_modules/"); i >= 0 {
			name = path[i+len("node_modules/"):]
		}
		if name == "" {
			continue
		}
		ps = append(ps, Package{Ecosystem: EcoNPM, Name: name, Version: p.Version})
	}
	if len(doc.Packages) == 0 {
		walkLock(doc.Dependencies, &ps)
	}
	return dedupe(ps), nil
}

type lockDep struct {
	Version      string             `json:"version"`
	Dependencies map[string]lockDep `json:"dependencies"`
}

func walkLock(m map[string]lockDep, ps *[]Package) {
	for name, d := range m {
		if d.Version != "" && !strings.Contains(d.Version, ":") && !strings.HasPrefix(d.Version, "file") {
			*ps = append(*ps, Package{Ecosystem: EcoNPM, Name: name, Version: d.Version})
		}
		walkLock(d.Dependencies, ps)
	}
}

func parseRequirements(data []byte) ([]Package, error) {
	var ps []Package
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") || strings.Contains(line, "://") {
			continue
		}
		if i := strings.IndexByte(line, ';'); i >= 0 { // environment markers
			line = strings.TrimSpace(line[:i])
		}
		i := strings.Index(line, "==")
		if i < 0 || strings.Contains(line, "===") {
			if j := strings.Index(line, "==="); j >= 0 {
				i = j
				line = line[:j] + "==" + line[j+3:]
			} else {
				continue
			}
		}
		name := strings.TrimSpace(line[:i])
		if k := strings.IndexByte(name, '['); k >= 0 {
			name = name[:k]
		}
		ver := strings.TrimSpace(line[i+2:])
		if k := strings.IndexAny(ver, " ,"); k >= 0 {
			ver = ver[:k]
		}
		if name == "" || ver == "" || strings.Contains(ver, "*") {
			continue
		}
		ps = append(ps, Package{Ecosystem: EcoPyPI, Name: name, Version: ver})
	}
	return dedupe(ps), nil
}

func parseCargoLock(data []byte) ([]Package, error) {
	var ps []Package
	var name, ver, src string
	flush := func() {
		if name != "" && ver != "" && src != "" { // workspace crates have no source
			ps = append(ps, Package{Ecosystem: EcoCrates, Name: name, Version: ver})
		}
		name, ver, src = "", "", ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "[[package]]":
			flush()
		case strings.HasPrefix(line, "name ="):
			name = tomlStr(line)
		case strings.HasPrefix(line, "version ="):
			ver = tomlStr(line)
		case strings.HasPrefix(line, "source ="):
			src = tomlStr(line)
		}
	}
	flush()
	return dedupe(ps), nil
}

func tomlStr(line string) string {
	i := strings.IndexByte(line, '"')
	j := strings.LastIndexByte(line, '"')
	if i < 0 || j <= i {
		return ""
	}
	return line[i+1 : j]
}

func parseYarnLock(data []byte) ([]Package, error) {
	var ps []Package
	var names []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		raw := sc.Text()
		if strings.HasPrefix(raw, "#") || strings.TrimSpace(raw) == "" {
			continue
		}
		if raw[0] != ' ' && strings.HasSuffix(raw, ":") {
			names = nil
			for _, spec := range strings.Split(strings.TrimSuffix(raw, ":"), ",") {
				spec = strings.Trim(strings.TrimSpace(spec), `"`)
				if i := strings.LastIndex(spec, "@"); i > 0 {
					names = append(names, spec[:i])
				}
			}
			continue
		}
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "version ") && len(names) > 0 && strings.HasPrefix(raw, "  ") && !strings.HasPrefix(raw, "    ") {
			v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "version ")), `"`)
			for _, n := range names {
				ps = append(ps, Package{Ecosystem: EcoNPM, Name: n, Version: v})
			}
			names = nil
		}
	}
	return dedupe(ps), nil
}

func parseComposerLock(data []byte) ([]Package, error) {
	var doc struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var ps []Package
	for _, l := range [][]struct{ Name, Version string }{doc.Packages, doc.PackagesDev} {
		for _, p := range l {
			if p.Name != "" && p.Version != "" && !strings.HasPrefix(p.Version, "dev-") {
				ps = append(ps, Package{Ecosystem: EcoPackagist, Name: p.Name, Version: strings.TrimPrefix(p.Version, "v")})
			}
		}
	}
	return dedupe(ps), nil
}
