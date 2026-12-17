package deps

// OZ-013: OSV record model, local database loader and matcher.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/atg06/vigil/pkg/core"
)

// Record is an OSV vulnerability entry (subset of the schema).
type Record struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []Affected `json:"affected"`
	Refs     []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

// Affected is one OSV affected-package entry.
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced"`
			Fixed        string `json:"fixed"`
			LastAffected string `json:"last_affected"`
			Limit        string `json:"limit"`
		} `json:"events"`
	} `json:"ranges"`
	Versions         []string       `json:"versions"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

// DB is an in-memory OSV index.
type DB struct {
	Count int
	index map[string][]*Record
}

// Match is a record that affects a package version.
type Match struct {
	Record *Record
	Fixed  []string // fixed versions newer than the installed one
}

func normEco(e string) string {
	if i := strings.IndexByte(e, ':'); i >= 0 {
		e = e[:i]
	}
	return e
}

func normName(eco, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if eco == EcoPyPI {
		r := strings.NewReplacer("_", "-", ".", "-")
		name = r.Replace(name)
	}
	return name
}

func key(eco, name string) string { return eco + "\x00" + normName(eco, name) }

// NewDB builds a DB from records.
func NewDB(recs []*Record) *DB {
	db := &DB{index: map[string][]*Record{}}
	for _, r := range recs {
		db.Add(r)
	}
	return db
}

// Add indexes one record (withdrawn records are ignored).
func (db *DB) Add(r *Record) {
	if r == nil || r.ID == "" || r.Withdrawn != "" {
		return
	}
	if db.index == nil {
		db.index = map[string][]*Record{}
	}
	seen := map[string]bool{}
	for _, a := range r.Affected {
		k := key(normEco(a.Package.Ecosystem), a.Package.Name)
		if !seen[k] {
			seen[k] = true
			db.index[k] = append(db.index[k], r)
		}
	}
	db.Count++
}

// LoadDB loads OSV records from a JSON file (array, {"vulns":[...]} or single
// record) or from every .json file below a directory.
func LoadDB(path string) (*DB, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	db := &DB{index: map[string][]*Record{}}
	if !st.IsDir() {
		return db, loadFile(db, path)
	}
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".json") {
			if e := loadFile(db, p); e != nil {
				return fmt.Errorf("%s: %w", p, e)
			}
		}
		return nil
	})
	return db, err
}

func loadFile(db *DB, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	data = bytes.TrimPrefix(bytes.TrimSpace(data), []byte("\xef\xbb\xbf"))
	if len(data) == 0 {
		return nil
	}
	var recs []*Record
	switch data[0] {
	case '[':
		err = json.Unmarshal(data, &recs)
	case '{':
		var wrap struct {
			Vulns []*Record `json:"vulns"`
		}
		if err = json.Unmarshal(data, &wrap); err == nil && wrap.Vulns != nil {
			recs = wrap.Vulns
			break
		}
		var one Record
		if err = json.Unmarshal(data, &one); err == nil {
			recs = []*Record{&one}
		}
	default:
		err = fmt.Errorf("not a JSON document")
	}
	if err != nil {
		return err
	}
	for _, r := range recs {
		db.Add(r)
	}
	return nil
}

// Lookup returns all records affecting eco/name@version.
func (db *DB) Lookup(eco, name, version string) []Match {
	if db == nil {
		return nil
	}
	var out []Match
	for _, r := range db.index[key(eco, name)] {
		if fixed, hit := affects(r, eco, name, version); hit {
			out = append(out, Match{Record: r, Fixed: fixed})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Record.ID < out[j].Record.ID })
	return out
}

func affects(r *Record, eco, name, version string) (fixed []string, hit bool) {
	for _, a := range r.Affected {
		if normEco(a.Package.Ecosystem) != eco || normName(eco, a.Package.Name) != normName(eco, name) {
			continue
		}
		for _, v := range a.Versions {
			if v == version || Compare(eco, v, version) == 0 {
				hit = true
			}
		}
		for _, rg := range a.Ranges {
			if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
				continue
			}
			cmp := func(x, y string) int { return Compare(eco, x, y) }
			if rg.Type == "SEMVER" && eco != EcoPyPI {
				cmp = CompareSemver
			}
			type ev struct{ kind, ver string }
			var evs []ev
			for _, e := range rg.Events {
				switch {
				case e.Introduced != "":
					evs = append(evs, ev{"introduced", e.Introduced})
				case e.Fixed != "":
					evs = append(evs, ev{"fixed", e.Fixed})
				case e.LastAffected != "":
					evs = append(evs, ev{"last_affected", e.LastAffected})
				}
			}
			sort.SliceStable(evs, func(i, j int) bool {
				if evs[i].ver == "0" || evs[j].ver == "0" {
					return evs[i].ver == "0" && evs[j].ver != "0"
				}
				return cmp(evs[i].ver, evs[j].ver) < 0
			})
			in := false
			for _, e := range evs {
				switch e.kind {
				case "introduced":
					if e.ver == "0" || cmp(version, e.ver) >= 0 {
						in = true
					}
				case "fixed":
					if cmp(version, e.ver) >= 0 {
						in = false
					}
				case "last_affected":
					if cmp(version, e.ver) > 0 {
						in = false
					}
				}
			}
			if in {
				hit = true
				for _, e := range evs {
					if e.kind == "fixed" && cmp(e.ver, version) > 0 {
						fixed = append(fixed, e.ver)
					}
				}
			}
		}
	}
	fixed = uniqSorted(fixed, eco)
	return fixed, hit
}

func uniqSorted(in []string, eco string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return Compare(eco, out[i], out[j]) < 0 })
	return out
}

// SeverityOf derives a severity from database_specific.severity or CVSS data.
func SeverityOf(r *Record) core.Severity {
	if s, ok := sevWord(r.DatabaseSpecific); ok {
		return s
	}
	for _, a := range r.Affected {
		if s, ok := sevWord(a.DatabaseSpecific); ok {
			return s
		}
	}
	best := -1.0
	for _, s := range r.Severity {
		if sc, ok := cvssScore(s.Score); ok && sc > best {
			best = sc
		}
	}
	if best < 0 {
		return core.Medium
	}
	return fromScore(best)
}

func fromScore(sc float64) core.Severity {
	switch {
	case sc >= 9:
		return core.Critical
	case sc >= 7:
		return core.High
	case sc >= 4:
		return core.Medium
	case sc > 0:
		return core.Low
	}
	return core.Info
}

func sevWord(m map[string]any) (core.Severity, bool) {
	v, ok := m["severity"].(string)
	if !ok {
		return 0, false
	}
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "CRITICAL":
		return core.Critical, true
	case "HIGH":
		return core.High, true
	case "MODERATE", "MEDIUM":
		return core.Medium, true
	case "LOW":
		return core.Low, true
	case "NONE", "INFO":
		return core.Info, true
	}
	return 0, false
}

// cvssScore accepts a numeric score or a CVSS v3.x vector.
func cvssScore(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, true
	}
	if strings.HasPrefix(s, "CVSS:3") {
		return cvss3(s)
	}
	return 0, false
}

func cvss3(vec string) (float64, bool) {
	m := map[string]string{}
	for _, p := range strings.Split(vec, "/")[1:] {
		if i := strings.IndexByte(p, ':'); i > 0 {
			m[p[:i]] = p[i+1:]
		}
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	changed := m["S"] == "C"
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = 0.62
		if changed {
			pr = 0.68
		}
	case "H":
		pr = 0.27
		if changed {
			pr = 0.5
		}
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, i, a := cia[m["C"]], cia[m["I"]], cia[m["A"]]
	if av == 0 || ac == 0 || ui == 0 || pr == 0 || m["S"] == "" {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var imp float64
	if changed {
		imp = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		imp = 6.42 * iss
	}
	if imp <= 0 {
		return 0, true
	}
	expl := 8.22 * av * ac * pr * ui
	var base float64
	if changed {
		base = math.Min(1.08*(imp+expl), 10)
	} else {
		base = math.Min(imp+expl, 10)
	}
	return math.Ceil(base*10-1e-9) / 10, true
}
