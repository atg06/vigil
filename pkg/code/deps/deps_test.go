package deps

// OZ-013 tests (fixtures in testdata/, all names and advisories are fake).

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
)

func TestOZ013_Semver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"v1.2.3", "1.2.3", 0}, {"1.2.3", "1.10.0", -1}, {"2.0.0", "1.99.99", 1},
		{"1.2.5-beta.1", "1.2.5", -1}, {"1.0.0-alpha", "1.0.0-alpha.1", -1}, {"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"1.0.0-rc.1", "1.0.0-beta.11", 1}, {"1.0.0+build5", "1.0.0", 0}, {"1.2", "1.2.0", 0},
		{"v0.0.0-20200101000000-abcdef123456", "v0.0.0-20210101000000-000000000000", -1},
		{"v2.0.0+incompatible", "v2.0.0", 0},
	}
	for _, c := range cases {
		if got := CompareSemver(c.a, c.b); got != c.want {
			t.Errorf("CompareSemver(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
		if got := CompareSemver(c.b, c.a); got != -c.want {
			t.Errorf("CompareSemver(%s,%s)=%d want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestOZ013_PEP440(t *testing.T) {
	order := []string{"1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1", "1.10", "1!0.5"}
	for i := 0; i+1 < len(order); i++ {
		if ComparePEP440(order[i], order[i+1]) != -1 || ComparePEP440(order[i+1], order[i]) != 1 {
			t.Errorf("expected %s < %s", order[i], order[i+1])
		}
	}
	if ComparePEP440("1.0", "1.0.0") != 0 || ComparePEP440("1.0-1", "1.0.post1") != 0 {
		t.Error("equivalence failed")
	}
}

func TestOZ013_Parsers(t *testing.T) {
	get := func(f string) []Package {
		ps, err := ParseFile(filepath.Join("testdata", "proj", f))
		if err != nil {
			t.Fatal(f, err)
		}
		return ps
	}
	has := func(ps []Package, name, ver string) bool {
		for _, p := range ps {
			if p.Name == name && p.Version == ver {
				return true
			}
		}
		return false
	}
	g := get("go.mod")
	if len(g) != 4 || !has(g, "github.com/example/webkit", "v1.3.0") || !has(g, "golang.org/x/fakelib", "v0.3.1") || !has(g, "github.com/example/safe", "v1.5.0") {
		t.Errorf("go.mod: %+v", g)
	}
	n := get("package-lock.json")
	if len(n) != 3 || !has(n, "left-padz", "1.2.3") || !has(n, "left-padz", "2.0.0") || !has(n, "@scope/tool", "0.4.0") {
		t.Errorf("npm: %+v", n)
	}
	p := get("requirements.txt")
	if len(p) != 3 || !has(p, "fake_requests", "2.30.0") || !has(p, "pyyamlx", "5.3.1") || !has(p, "Flask-X", "1.0rc1") {
		t.Errorf("pip: %+v", p)
	}
	c := get("Cargo.lock")
	if len(c) != 2 || !has(c, "tinyparse", "0.9.5") {
		t.Errorf("cargo: %+v", c)
	}
	y := get("yarn.lock")
	if len(y) != 2 || !has(y, "@scope/tool", "0.4.1") || !has(y, "left-padz", "1.2.4") {
		t.Errorf("yarn: %+v", y)
	}
	cp := get("composer.lock")
	if len(cp) != 2 || !has(cp, "acme/forms", "3.0.5") || !has(cp, "acme/testing", "1.0.0") {
		t.Errorf("composer: %+v", cp)
	}
}

func TestOZ013_PackageLockV1(t *testing.T) {
	ps, err := parsePackageLock([]byte(`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}}}}`))
	if err != nil || len(ps) != 2 {
		t.Fatal(ps, err)
	}
}

func TestOZ013_LoadDBAndMatch(t *testing.T) {
	db, err := LoadDB(filepath.Join("testdata", "db"))
	if err != nil {
		t.Fatal(err)
	}
	if db.Count != 8 { // withdrawn excluded: 7 + 1 single-record file
		t.Fatalf("count %d", db.Count)
	}
	one, err := LoadDB(filepath.Join("testdata", "db", "osv.json"))
	if err != nil || one.Count != 7 {
		t.Fatal(one, err)
	}
	cases := []struct {
		eco, name, ver string
		ids            []string
	}{
		{EcoGo, "github.com/example/webkit", "v1.3.0", []string{"GO-FAKE-0001"}},
		{EcoGo, "github.com/example/webkit", "v1.4.2", nil},
		{EcoGo, "github.com/example/webkit", "v1.4.1", []string{"GO-FAKE-0001"}},
		{EcoGo, "github.com/example/safe", "v1.5.0", nil}, // withdrawn
		{EcoGo, "github.com/example/pseudo", "v0.0.0-20200101000000-abcdef123456", []string{"GO-FAKE-0004"}},
		{EcoGo, "github.com/example/pseudo", "v0.0.0-20220101000000-abcdef123456", nil},
		{EcoNPM, "left-padz", "1.2.3", []string{"GHSA-fake-npm1"}},
		{EcoNPM, "left-padz", "1.2.5-beta.1", []string{"GHSA-fake-npm1"}},
		{EcoNPM, "left-padz", "0.9.0", nil},
		{EcoNPM, "left-padz", "2.0.0", nil},
		{EcoPyPI, "fake_requests", "2.30.0", []string{"PYSEC-FAKE-1"}},
		{EcoPyPI, "fake.requests", "2.31.0rc1", []string{"PYSEC-FAKE-1"}},
		{EcoPyPI, "fake-requests", "2.31.0", nil},
		{EcoPyPI, "pyyamlx", "5.3.1", []string{"PYSEC-FAKE-2"}},
		{EcoPyPI, "pyyamlx", "5.4", nil},
		{EcoCrates, "tinyparse", "0.9.5", []string{"RUSTSEC-FAKE-1"}},
		{EcoCrates, "tinyparse", "0.9.9", []string{"RUSTSEC-FAKE-1"}},
		{EcoCrates, "tinyparse", "1.0.0", nil},
		{EcoPackagist, "acme/forms", "3.0.5", []string{"GHSA-fake-php1"}},
		{EcoPackagist, "acme/forms", "3.1.0", nil},
		{EcoNPM, "unknown", "1.0.0", nil},
	}
	for _, c := range cases {
		ms := db.Lookup(c.eco, c.name, c.ver)
		var got []string
		for _, m := range ms {
			got = append(got, m.Record.ID)
		}
		if strings.Join(got, ",") != strings.Join(c.ids, ",") {
			t.Errorf("%s %s@%s: got %v want %v", c.eco, c.name, c.ver, got, c.ids)
		}
	}
}

func TestOZ013_Severity(t *testing.T) {
	db, _ := LoadDB(filepath.Join("testdata", "db", "osv.json"))
	want := map[string]core.Severity{
		"GO-FAKE-0001": core.Critical, "GHSA-fake-npm1": core.High, "PYSEC-FAKE-1": core.Medium,
		"PYSEC-FAKE-2": core.Medium, "RUSTSEC-FAKE-1": core.Medium, "GHSA-fake-php1": core.Low,
	}
	for _, recs := range db.index {
		for _, r := range recs {
			if w, ok := want[r.ID]; ok && SeverityOf(r) != w {
				t.Errorf("%s: %s want %s", r.ID, SeverityOf(r), w)
			}
		}
	}
	for vec, w := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
	} {
		got, ok := cvssScore(vec)
		if w == 0 {
			continue
		}
		if !ok || got != w {
			t.Errorf("%s: got %v want %v", vec, got, w)
		}
	}
}

func TestOZ013_ScanFixtures(t *testing.T) {
	db, err := LoadDB(filepath.Join("testdata", "db"))
	if err != nil {
		t.Fatal(err)
	}
	col := &core.Collector{}
	st, err := Scan(context.Background(), filepath.Join("testdata", "proj"), db, col)
	if err != nil {
		t.Fatal(err)
	}
	fl := col.Findings()
	ids := map[string]core.Finding{}
	for _, f := range fl {
		ids[f.ID] = f
	}
	for _, id := range []string{"GO-FAKE-0001", "GO-FAKE-0004", "GHSA-fake-npm1", "PYSEC-FAKE-1", "PYSEC-FAKE-2", "RUSTSEC-FAKE-1", "GHSA-fake-php1"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if _, ok := ids["GO-FAKE-0003"]; ok {
		t.Error("replace directive should resolve fakelib to fixed 0.3.1")
	}
	// left-padz 1.2.3 (npm lock) and 1.2.4 (yarn) both hit; 2.0.0 not
	n := 0
	for _, f := range fl {
		if f.ID == "GHSA-fake-npm1" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("npm hits %d", n)
	}
	f := ids["GO-FAKE-0001"]
	if f.Module != "deps" || f.Severity != core.Critical || f.Matched != "go.mod:github.com/example/webkit@v1.3.0" ||
		!strings.Contains(f.Remediation, "1.4.2") || f.Meta["aliases"] != "CVE-2099-0001" || len(f.References) < 2 {
		t.Errorf("%+v", f)
	}
	if st.Files != 6 || st.Packages != 16 || st.Vulnerable != 8 {
		t.Errorf("%+v", st)
	}
	// nil db is inventory only
	col2 := &core.Collector{}
	if _, err := Scan(context.Background(), filepath.Join("testdata", "proj"), nil, col2); err != nil || len(col2.Findings()) != 0 {
		t.Fatal("nil db should yield no findings")
	}
}

func TestOZ013_SBOM(t *testing.T) {
	pkgs, files, err := Collect(context.Background(), filepath.Join("testdata", "proj"))
	if err != nil || files != 6 {
		t.Fatal(files, err)
	}
	var buf bytes.Buffer
	if err := WriteSBOM(&buf, pkgs); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BomFormat, SpecVersion, SerialNumber string
		Components                           []struct{ Name, Version, PURL string }
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.5" || !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || len(doc.Components) == 0 {
		t.Fatalf("%+v", doc)
	}
	purls := map[string]bool{}
	for _, c := range doc.Components {
		purls[c.PURL] = true
	}
	for _, p := range []string{"pkg:golang/github.com/example/webkit@1.3.0", "pkg:npm/@scope/tool@0.4.0", "pkg:pypi/fake-requests@2.30.0", "pkg:cargo/tinyparse@0.9.5", "pkg:composer/acme/forms@3.0.5"} {
		if !purls[strings.Replace(p, "@scope", "@scope", 1)] && !purls[strings.Replace(p, "pkg:npm/@scope", "pkg:npm/%40scope", 1)] {
			t.Errorf("missing purl %s in %v", p, purls)
		}
	}
}

func TestOZ013_CLI(t *testing.T) {
	var out, errb bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &out, &errb
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()

	proj := filepath.Join("testdata", "proj")
	jsonOut := filepath.Join(t.TempDir(), "o.json")
	code := cli.Main([]string{"vigil", "deps", "-path", proj, "-db", filepath.Join("testdata", "db"), "-o", jsonOut, "-silent"})
	if code != cli.ExitFindings {
		t.Fatalf("exit %d, stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "GO-FAKE-0001") || !strings.Contains(out.String(), "CRITICAL") {
		t.Fatal(out.String())
	}
	b, err := os.ReadFile(jsonOut)
	var fl []core.Finding
	if err != nil || json.Unmarshal(b, &fl) != nil || len(fl) < 7 {
		t.Fatal(err, len(fl))
	}

	out.Reset()
	if code := cli.Main([]string{"vigil", "deps", "-path", proj, "-sbom"}); code != 0 || !strings.Contains(out.String(), `"CycloneDX"`) {
		t.Fatalf("sbom exit %d %s", code, out.String())
	}
	if code := cli.Main([]string{"vigil", "deps", "-path", "/nonexistent-vigil-path"}); code != cli.ExitError {
		t.Fatalf("exit %d", code)
	}
	if code := cli.Main([]string{"vigil", "deps", "-path", proj, "-db", "/nonexistent-vigil-db"}); code != cli.ExitError {
		t.Fatalf("exit %d", code)
	}
}
