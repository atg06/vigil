package templates

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/atg06/vigil/pkg/core"
)

// OZ-005: CAA is accepted but skipped silently (stdlib cannot resolve it).
func TestOZ005_CAASkippedSilently(t *testing.T) {
	fr := newFake()
	fs, st := runWith(t, func(e *Engine) { e.Resolver = fr }, []string{"example.test"},
		dnsTpl("dns-caa", "CAA", "    matchers:\n      - type: word\n        words: [\"x\"]\n"),
		dnsTpl("dns-a", "A", "    matchers:\n      - type: word\n        words: [\"93.184.216.34\"]\n"))
	if hasID(fs, "dns-caa") || !hasID(fs, "dns-a") || st.Errors != 0 {
		t.Fatalf("ids=%v errors=%d", ids(fs), st.Errors)
	}
}

// OZ-005: tls_version real value format ("tls10".."tls13") matches the shipped template.
func TestOZ005_DeprecatedTLSTemplateMatchesEngineFormat(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "templates", "ssl", "ssl-deprecated-tls-version.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		min, max uint16
		want     bool
	}{
		{"tls10", tls.VersionTLS10, tls.VersionTLS10, true},
		{"tls11", tls.VersionTLS11, tls.VersionTLS11, true},
		{"tls12", tls.VersionTLS12, tls.VersionTLS12, false},
	}
	for _, c := range cases {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.TLS = &tls.Config{MinVersion: c.min, MaxVersion: c.max}
		srv.StartTLS()
		fs, _ := run(t, []string{srv.URL}, string(b))
		srv.Close()
		if got := hasID(fs, "ssl-deprecated-tls-version"); got != c.want {
			t.Errorf("%s: matched=%v want %v (%v)", c.name, got, c.want, ids(fs))
		}
	}
}

// OZ-016: LoadFS loads from an fs.FS and honours filters / duplicates / errors.
func TestOZ016_LoadFS(t *testing.T) {
	y := func(id, sev string) []byte {
		return []byte("id: " + id + "\ninfo:\n  name: n\n  author: a\n  severity: " + sev + "\n  description: d\nhttp:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: word\n        words: [x]\n")
	}
	m := fstest.MapFS{
		"a/one.yaml":   {Data: y("one", "low")},
		"a/two.yml":    {Data: y("two", "high")},
		"b/dup.yaml":   {Data: y("one", "low")},
		"b/bad.yaml":   {Data: []byte("not: [valid")},
		"b/readme.txt": {Data: []byte("ignore")},
	}
	res := LoadFS(m, Filter{})
	if len(res.Templates) != 2 || len(res.Errors) != 2 || res.Files != 4 {
		t.Fatalf("templates=%d errors=%v files=%d", len(res.Templates), res.Errors, res.Files)
	}
	res = LoadFS(m, Filter{Severities: []core.Severity{core.High}})
	if len(res.Templates) != 1 || res.Templates[0].ID != "two" || res.Filtered != 1 {
		t.Fatalf("filter: %+v", res)
	}
}
