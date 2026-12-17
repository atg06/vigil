package templates

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

// OZ-004

const hdr = `id: %s
info:
  name: Test %s
  author: [tester]
  severity: medium
  description: desc
  remediation: fix it
  reference: [https://example.com/ref]
  tags: alpha,beta
  classification:
    cve-id: CVE-2024-0001
    cwe-id: [CWE-200]
`

func tpl(id, body string) string { return fmt.Sprintf(hdr, id, id) + body }

func site() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Header().Set("Content-Type", "text/html")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "xyz789"})
		fmt.Fprint(w, "<html><title>Admin Console</title>version: 2.4.49 token=abc123;</html>")
	})
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"a":{"v":["one","two"],"n":7},"ok":true}`)
	})
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	})
	return httptest.NewServer(mux)
}

func TestOZ004_MatcherTypes(t *testing.T) {
	srv := site()
	defer srv.Close()
	cases := []struct {
		name  string
		body  string
		match bool
	}{
		{"word-body", "words: [\"Admin Console\"]\n", true},
		{"word-body-miss", "words: [\"Nothing Here\"]\n", false},
		{"word-case-sens", "words: [\"admin console\"]\n", false},
		{"word-case-insens", "words: [\"admin console\"]\n    case-insensitive: true\n", true},
		{"word-header", "part: header\n    words: [\"nginx/1.18.0\"]\n", true},
		{"word-header-not-in-body", "part: body\n    words: [\"nginx/1.18.0\"]\n", false},
		{"word-all", "part: all\n    words: [\"nginx\", \"Admin\"]\n    condition: and\n", true},
		{"word-and-fail", "words: [\"Admin\", \"IIS\"]\n    condition: and\n", false},
		{"word-or", "words: [\"IIS\", \"Admin\"]\n    condition: or\n", true},
		{"word-status-part", "part: status\n    words: [\"200\"]\n", true},
		{"word-named-header-part", "part: x_powered_by\n    words: [\"PHP/8\"]\n", true},
		{"word-negative", "words: [\"Nothing Here\"]\n    negative: true\n", true},
		{"word-negative-fail", "words: [\"Admin\"]\n    negative: true\n", false},
		{"regex", "regex: [\"version: [0-9.]+\"]\n", true},
		{"regex-miss", "regex: [\"^version\"]\n", false},
		{"regex-header", "part: header\n    regex: [\"(?i)server: NGINX/1\\\\.\\\\d+\"]\n", true},
		{"regex-and", "regex: [\"Admin\", \"token=\\\\w+\"]\n    condition: and\n", true},
		{"regex-ci", "regex: [\"ADMIN CONSOLE\"]\n    case-insensitive: true\n", true},
		{"status", "status: [200, 201]\n", true},
		{"status-miss", "status: [404]\n", false},
		{"size", "size: [%d]\n", true},
		{"size-miss", "size: [3]\n", false},
		{"dsl", "dsl:\n      - 'status_code == 200 && contains(body, \"Admin\")'\n", true},
		{"dsl-header-var", "dsl:\n      - 'contains(server, \"nginx\") && compare_versions(\"2.4.49\", \">= 2.4.0\")'\n", true},
		{"dsl-miss", "dsl:\n      - 'status_code == 404'\n", false},
		{"dsl-undefined-var-is-false", "dsl:\n      - 'nonexistent == 1'\n", false},
		{"dsl-and", "dsl:\n      - 'status_code == 200'\n      - 'contains(body, \"IIS\")'\n    condition: and\n", false},
		{"dsl-or", "dsl:\n      - 'status_code == 200'\n      - 'contains(body, \"IIS\")'\n", true},
		{"binary", "binary: [\"3c68746d6c3e\"]\n", true},
		{"binary-miss", "binary: [\"deadbeef\"]\n", false},
	}
	const bodyLen = len("<html><title>Admin Console</title>version: 2.4.49 token=abc123;</html>")
	for _, c := range cases {
		typ := strings.SplitN(c.name, "-", 2)[0]
		body := c.body
		if strings.Contains(body, "%d") {
			body = fmt.Sprintf(body, bodyLen)
		}
		body = strings.TrimSuffix(strings.ReplaceAll(body, "\n", "\n    "), "    ")
		y := tpl("m-"+c.name, "http:\n  - method: GET\n    path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: "+typ+"\n        "+body)
		fs, st := run(t, []string{srv.URL}, y)
		if got := len(fs) == 1; got != c.match {
			t.Errorf("%s: match=%v want %v (errors=%v)", c.name, got, c.match, st.ErrorSamples)
		}
	}
}

func TestOZ004_MatchersConditionAndNames(t *testing.T) {
	srv := site()
	defer srv.Close()
	y := func(id, cond string) string {
		return tpl(id, `http:
  - path: ["{{BaseURL}}/"]
    matchers-condition: `+cond+`
    matchers:
      - type: status
        name: is-ok
        status: [200]
      - type: word
        name: has-admin
        words: ["Admin"]
      - type: word
        name: has-iis
        words: ["IIS"]
`)
	}
	fs, _ := run(t, []string{srv.URL}, y("cond-or", "or"), y("cond-and", "and"))
	if !hasID(fs, "cond-or") || hasID(fs, "cond-and") {
		t.Fatalf("or/and wrong: %v", ids(fs))
	}
	for _, f := range fs {
		if f.Meta["matcher-name"] != "has-admin,is-ok" && f.Meta["matcher-name"] != "is-ok,has-admin" {
			t.Errorf("matcher-name = %q", f.Meta["matcher-name"])
		}
	}
	// and with all three passing
	y2 := tpl("cond-and-ok", `http:
  - path: ["{{BaseURL}}/"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        name: only-named
        words: ["Admin"]
      - type: word
        words: ["IIS"]
        negative: true
`)
	fs, _ = run(t, []string{srv.URL}, y2)
	if len(fs) != 1 || fs[0].Meta["matcher-name"] != "only-named" {
		t.Fatalf("and-ok: %+v", fs)
	}
}

func TestOZ004_FindingFields(t *testing.T) {
	srv := site()
	defer srv.Close()
	fs, _ := run(t, []string{srv.URL}, tpl("fields", `http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        words: ["Admin Console"]
`))
	if len(fs) != 1 {
		t.Fatalf("findings: %d", len(fs))
	}
	f := fs[0]
	if f.ID != "fields" || f.Name != "Test fields" || f.Severity != core.Medium || f.Module != "template" {
		t.Errorf("basic fields: %+v", f)
	}
	if f.Target != srv.URL || f.Matched != srv.URL+"/" {
		t.Errorf("target/matched = %q %q", f.Target, f.Matched)
	}
	if f.Description != "desc" || f.Remediation != "fix it" {
		t.Errorf("desc/remediation: %q %q", f.Description, f.Remediation)
	}
	if strings.Join(f.Tags, ",") != "alpha,beta" {
		t.Errorf("tags = %v", f.Tags)
	}
	if len(f.References) != 1 || f.References[0] != "https://example.com/ref" {
		t.Errorf("refs = %v", f.References)
	}
	if f.Meta["protocol"] != "http" || f.Meta["cve-id"] != "CVE-2024-0001" || f.Meta["cwe-id"] != "CWE-200" {
		t.Errorf("meta = %v", f.Meta)
	}
	if !strings.Contains(f.Evidence, "GET / HTTP/1.1") || !strings.Contains(f.Evidence, "Admin Console") || !strings.Contains(f.Evidence, "200 OK") {
		t.Errorf("evidence lacks request/response:\n%s", f.Evidence)
	}
	if len(f.Evidence) > core.MaxEvidence+20 {
		t.Errorf("evidence too long: %d", len(f.Evidence))
	}
	if f.Timestamp.IsZero() {
		t.Error("timestamp")
	}
}

func TestOZ004_EvidenceWindowsAroundMatch(t *testing.T) {
	big := strings.Repeat("A", 5000) + "NEEDLE-HERE" + strings.Repeat("B", 3000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, big) }))
	defer srv.Close()
	fs, _ := run(t, []string{srv.URL}, tpl("window", `http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        words: ["NEEDLE-HERE"]
`))
	if len(fs) != 1 || !strings.Contains(fs[0].Evidence, "NEEDLE-HERE") {
		t.Fatalf("evidence window misses the match: %d findings", len(fs))
	}
	if len(fs[0].Evidence) > core.MaxEvidence+20 {
		t.Errorf("len = %d", len(fs[0].Evidence))
	}
}

func TestOZ004_Extractors(t *testing.T) {
	srv := site()
	defer srv.Close()
	fs, _ := run(t, []string{srv.URL}, tpl("extract", `http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: regex
        name: ver
        part: body
        group: 1
        regex: ["version: ([0-9.]+)"]
      - type: kval
        name: powered
        kval: [X-Powered-By, Server]
      - type: kval
        name: cookie
        kval: [session]
      - type: dsl
        name: upper
        dsl: ['to_upper(server)']
      - type: regex
        regex: ["token=(\\w+)"]
        group: 1
  - path: ["{{BaseURL}}/json"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: json
        name: items
        json: [".a.v[]", ".a.n"]
`))
	if len(fs) != 2 {
		t.Fatalf("findings = %d", len(fs))
	}
	var a, b core.Finding
	for _, f := range fs {
		if strings.HasSuffix(f.Matched, "/json") {
			b = f
		} else {
			a = f
		}
	}
	chk := func(m map[string][]string, k string, want ...string) {
		t.Helper()
		got := m[k]
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("extracted[%s] = %v, want %v", k, got, want)
		}
	}
	chk(a.Extracted, "ver", "2.4.49")
	chk(a.Extracted, "powered", "PHP/8.1.2", "nginx/1.18.0")
	chk(a.Extracted, "cookie", "xyz789")
	chk(a.Extracted, "upper", "NGINX/1.18.0")
	chk(a.Extracted, "regex", "abc123")
	chk(b.Extracted, "items", "one", "two", "7")
}

func TestOZ004_ExtractorChainInternal(t *testing.T) {
	var gotTok, gotCookie atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"csrf":"tok-42"}`)
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		gotTok.Store(r.URL.Query().Get("t"))
		gotCookie.Store(r.Header.Get("X-Csrf"))
		fmt.Fprint(w, "welcome tok-42")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fs, st := run(t, []string{srv.URL}, tpl("chain", `http:
  - path: ["{{BaseURL}}/login"]
    extractors:
      - type: json
        name: csrf
        internal: true
        json: [".csrf"]
  - path: ["{{BaseURL}}/api?t={{csrf}}"]
    headers:
      X-Csrf: "{{csrf}}"
    matchers:
      - type: dsl
        dsl: ['contains(body, csrf)']
`))
	if gotTok.Load() != "tok-42" || gotCookie.Load() != "tok-42" {
		t.Fatalf("variable not passed: %v %v", gotTok.Load(), gotCookie.Load())
	}
	if len(fs) != 1 || st.Requests != 2 {
		t.Fatalf("findings=%d requests=%d", len(fs), st.Requests)
	}
	if len(fs[0].Extracted) != 0 {
		t.Errorf("internal extractor must not be reported: %v", fs[0].Extracted)
	}
}

func TestOZ004_InternalMatcherGate(t *testing.T) {
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/gate-ok", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ready") })
	mux.HandleFunc("/gate-no", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "closed") })
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "secret") })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mk := func(id, gate string) string {
		return tpl(id, `http:
  - path: ["{{BaseURL}}/`+gate+`"]
    matchers:
      - type: word
        words: ["ready"]
        internal: true
  - path: ["{{BaseURL}}/final"]
    matchers:
      - type: word
        words: ["secret"]
`)
	}
	fs, _ := run(t, []string{srv.URL}, mk("gate-pass", "gate-ok"))
	if len(fs) != 1 || hits.Load() != 1 {
		t.Fatalf("pass: findings=%d final-hits=%d", len(fs), hits.Load())
	}
	fs, _ = run(t, []string{srv.URL}, mk("gate-fail", "gate-no"))
	if len(fs) != 0 || hits.Load() != 1 {
		t.Fatalf("fail must stop the template: findings=%d final-hits=%d", len(fs), hits.Load())
	}
}

func TestOZ004_Payloads(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	cases := []struct {
		attack string
		want   []string
	}{
		{"clusterbomb", []string{"/a/1", "/a/2", "/a/3", "/b/1", "/b/2", "/b/3"}},
		{"pitchfork", []string{"/a/1", "/b/2"}},
	}
	for _, c := range cases {
		mu.Lock()
		seen = map[string]int{}
		mu.Unlock()
		fs, _ := run(t, []string{srv.URL}, tpl("pl-"+c.attack, `http:
  - path: ["{{BaseURL}}/{{user}}/{{pass}}"]
    attack: `+c.attack+`
    payloads:
      user: [a, b]
      pass: [1, 2, 3]
    matchers:
      - type: word
        words: ["ok"]
`))
		var got []string
		mu.Lock()
		for p := range seen {
			got = append(got, p)
		}
		mu.Unlock()
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(c.want, ",") || len(fs) != len(c.want) {
			t.Errorf("%s: requests %v findings %d, want %v", c.attack, got, len(fs), c.want)
		}
	}
	// batteringram (default): the same value fills every placeholder
	mu.Lock()
	seen = map[string]int{}
	mu.Unlock()
	run(t, []string{srv.URL}, tpl("pl-ram", `http:
  - path: ["{{BaseURL}}/{{w}}/{{w}}"]
    payloads:
      w: [x, y, z]
    matchers:
      - type: status
        status: [200]
`))
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 || seen["/x/x"] != 1 || seen["/z/z"] != 1 {
		t.Errorf("batteringram: %v", seen)
	}
}

func TestOZ004_PayloadLimit(t *testing.T) {
	var big []string
	for i := 0; i < 40; i++ {
		big = append(big, fmt.Sprint(i))
	}
	p := map[string][]string{"a": big, "b": big}
	if _, err := payloadCombos(p, "clusterbomb"); err == nil {
		t.Error("1600 combos must be rejected")
	}
	if c, err := payloadCombos(p, "pitchfork"); err != nil || len(c) != 40 {
		t.Errorf("pitchfork: %d %v", len(c), err)
	}
}

func TestOZ004_StopAtFirstMatch(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); fmt.Fprint(w, "hit") }))
	defer srv.Close()
	mk := func(id string, stop bool) string {
		return tpl(id, fmt.Sprintf(`http:
  - path: ["{{BaseURL}}/1", "{{BaseURL}}/2", "{{BaseURL}}/3"]
    stop-at-first-match: %v
    matchers:
      - type: word
        words: [hit]
`, stop))
	}
	fs, _ := run(t, []string{srv.URL}, mk("stop-yes", true))
	if len(fs) != 1 || n.Load() != 1 {
		t.Errorf("stop: findings=%d requests=%d", len(fs), n.Load())
	}
	n.Store(0)
	fs, _ = run(t, []string{srv.URL}, mk("stop-no", false))
	if len(fs) != 3 || n.Load() != 3 {
		t.Errorf("no stop: findings=%d requests=%d", len(fs), n.Load())
	}
}

func TestOZ004_CacheSingleRequest(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		time.Sleep(50 * time.Millisecond) // widen the race window: concurrent jobs must coalesce
		fmt.Fprint(w, "alpha beta gamma")
	}))
	defer srv.Close()
	var ys []string
	for i, w := range []string{"alpha", "beta", "gamma", "delta", "alpha"} {
		ys = append(ys, tpl(fmt.Sprintf("cache-%d", i), `http:
  - path: ["{{BaseURL}}/shared"]
    matchers:
      - type: word
        words: [`+w+`]
`))
	}
	fs, st := run(t, []string{srv.URL}, ys...)
	if n.Load() != 1 {
		t.Fatalf("server saw %d requests, want exactly 1", n.Load())
	}
	if len(fs) != 4 || st.Requests != 1 || st.CacheHits != 4 || st.Jobs != 5 || st.Matches != 4 {
		t.Errorf("findings=%d stats=%+v", len(fs), st)
	}
	// different method/body/header must not share an entry
	n.Store(0)
	run(t, []string{srv.URL},
		tpl("c-a", "http:\n  - path: [\"{{BaseURL}}/x\"]\n    matchers:\n      - type: status\n        status: [200]\n"),
		tpl("c-b", "http:\n  - path: [\"{{BaseURL}}/x\"]\n    headers:\n      X-A: b\n    matchers:\n      - type: status\n        status: [200]\n"),
		tpl("c-c", "http:\n  - method: POST\n    path: [\"{{BaseURL}}/x\"]\n    body: hi\n    matchers:\n      - type: status\n        status: [200]\n"),
	)
	if n.Load() != 3 {
		t.Errorf("distinct requests were merged: %d", n.Load())
	}
}

func TestOZ004_Redirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "other-host-body") }))
	defer other.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/final", http.StatusFound) })
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "final-body") })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/y", http.StatusFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	m := func(id, path, flags, word string) string {
		return tpl(id, "http:\n  - path: [\"{{BaseURL}}"+path+"\"]\n"+flags+"    matchers:\n      - type: word\n        part: all\n        words: ["+word+"]\n")
	}
	// not followed by default: the 302 itself is what gets matched
	fs, _ := run(t, []string{srv.URL},
		tpl("rd-off-302", "http:\n  - path: [\"{{BaseURL}}/r\"]\n    matchers:\n      - type: status\n        status: [302]\n"),
		m("rd-off-final", "/r", "", "final-body"))
	if !hasID(fs, "rd-off-302") || hasID(fs, "rd-off-final") {
		t.Errorf("redirect handling without redirects: true: %v", ids(fs))
	}
	fs, _ = run(t, []string{srv.URL}, m("rd-on", "/r", "    redirects: true\n", "final-body"))
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Matched, "/final") {
		t.Fatalf("redirects: true: %+v", fs)
	}
	// loop is bounded by max-redirects
	_, st := run(t, []string{srv.URL}, m("rd-loop", "/loop", "    redirects: true\n    max-redirects: 3\n", "zzz"))
	if st.Requests != 4 {
		t.Errorf("loop requests = %d, want 4 (1 + 3 redirects)", st.Requests)
	}
	// cross-host: refused without a guard...
	fs, _ = run(t, []string{srv.URL}, m("rd-x", "/x", "    redirects: true\n", "other-host-body"))
	if len(fs) != 0 {
		t.Error("cross-host redirect followed without a guard")
	}
	// ...followed when the guard allows it...
	var guarded atomic.Int64
	guard := func(e *Engine) { e.Guard = func(string) error { guarded.Add(1); return nil } }
	fs, _ = runWith(t, guard, []string{srv.URL}, m("rd-x2", "/x", "    redirects: true\n", "other-host-body"))
	if len(fs) != 1 || guarded.Load() < 2 {
		t.Errorf("guarded cross-host: findings=%d guard calls=%d", len(fs), guarded.Load())
	}
	// ...and never with host-redirects (same host only)
	fs, _ = runWith(t, guard, []string{srv.URL}, m("rd-x3", "/x", "    host-redirects: true\n", "other-host-body"))
	if len(fs) != 0 {
		t.Error("host-redirects must stay on the same host")
	}
	fs, _ = run(t, []string{srv.URL}, m("rd-host", "/r", "    host-redirects: true\n", "final-body"))
	if len(fs) != 1 {
		t.Error("host-redirects should follow same-host redirects")
	}
	// scope guard rejecting the redirect target
	fs, _ = runWith(t, func(e *Engine) {
		e.Guard = func(s string) error {
			if strings.Contains(s, other.Listener.Addr().String()) {
				return fmt.Errorf("out of scope")
			}
			return nil
		}
	}, []string{srv.URL}, m("rd-x4", "/x", "    redirects: true\n", "other-host-body"))
	if len(fs) != 0 {
		t.Error("guard rejection must stop the redirect")
	}
}

func TestOZ004_AbsoluteURLOffTargetBlocked(t *testing.T) {
	var offHits atomic.Int64
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { offHits.Add(1) }))
	defer off.Close()
	srv := site()
	defer srv.Close()
	y := tpl("offhost", "http:\n  - path: [\""+off.URL+"/steal\"]\n    matchers:\n      - type: status\n        status: [200]\n")
	_, st := run(t, []string{srv.URL}, y)
	if offHits.Load() != 0 || st.Errors != 1 {
		t.Errorf("off-target request was sent: hits=%d errors=%d", offHits.Load(), st.Errors)
	}
}

func TestOZ004_RawAndMethods(t *testing.T) {
	var got struct {
		sync.Mutex
		method, body, host, ct string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Lock()
		got.method, got.body, got.host, got.ct = r.Method, string(b), r.Host, r.Header.Get("Content-Type")
		got.Unlock()
		fmt.Fprint(w, "posted")
	}))
	defer srv.Close()
	fs, _ := run(t, []string{srv.URL}, tpl("raw-post", `http:
  - raw:
      - |
        POST /submit?x=1 HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded
        Content-Length: 999

        a=1&b={{randstr}}
    matchers:
      - type: word
        words: [posted]
`))
	got.Lock()
	defer got.Unlock()
	if len(fs) != 1 || got.method != "POST" || !strings.HasPrefix(got.body, "a=1&b=") || len(got.body) != len("a=1&b=")+27 {
		t.Fatalf("raw: findings=%d method=%q body=%q", len(fs), got.method, got.body)
	}
	if got.host != strings.TrimPrefix(srv.URL, "http://") || got.ct != "application/x-www-form-urlencoded" {
		t.Errorf("host=%q ct=%q", got.host, got.ct)
	}
	m, p, h, b, err := parseRaw("\n GET /a HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n\r\nbody\r\n")
	if err != nil || m != "GET" || p != "/a" || len(h) != 2 || b != "body" {
		t.Errorf("parseRaw: %q %q %v %q %v", m, p, h, b, err)
	}
	for _, bad := range []string{"GET", "GET /a HTTP/1.1\nNoColonHeader\n\n"} {
		if _, _, _, _, err := parseRaw(bad); err == nil {
			t.Errorf("parseRaw(%q) should fail", bad)
		}
	}
}

func TestOZ004_UnsafeMethodsBlocked(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); fmt.Fprint(w, "x") }))
	defer srv.Close()
	put := func(extra string) string {
		return tpl("put-tpl", extra+"http:\n  - method: DELETE\n    path: [\"{{BaseURL}}/r\"]\n    matchers:\n      - type: status\n        status: [200]\n")
	}
	// non-destructive template: method refused at runtime
	_, st := run(t, []string{srv.URL}, put(""))
	if n.Load() != 0 || st.Errors != 1 {
		t.Errorf("DELETE sent from a non-destructive template: hits=%d errors=%d", n.Load(), st.Errors)
	}
	// destructive template is skipped without the intrusive switch
	_, st = run(t, []string{srv.URL}, put("destructive: true\n"))
	if n.Load() != 0 || st.SkippedIntr != 1 {
		t.Errorf("destructive not skipped: hits=%d skipped=%d", n.Load(), st.SkippedIntr)
	}
	// intrusive tag alone also skips
	_, st = run(t, []string{srv.URL}, strings.Replace(tpl("tagged", "http:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n"), "tags: alpha,beta", "tags: alpha,intrusive", 1))
	if n.Load() != 0 || st.SkippedIntr != 1 {
		t.Errorf("intrusive tag not skipped: hits=%d skipped=%d", n.Load(), st.SkippedIntr)
	}
	// both opt-ins together allow it
	run2 := func(e *Engine) { e.IncludeIntrusive = true }
	fs, _ := runWith(t, run2, []string{srv.URL}, put("destructive: true\n"))
	if n.Load() != 1 || len(fs) != 1 {
		t.Errorf("opted-in DELETE: hits=%d findings=%d", n.Load(), len(fs))
	}
}

func TestOZ004_VariablesAndBuiltins(t *testing.T) {
	var mu sync.Mutex
	var paths, hosts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.RequestURI())
		hosts = append(hosts, r.Header.Get("X-Host"))
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	y := tpl("vars", `variables:
  dir: admin
  full: "{{dir}}/index-{{Port}}"
http:
  - path:
      - "{{BaseURL}}/{{full}}"
      - "{{RootURL}}/root?h={{Hostname}}&s={{Scheme}}&p={{Path}}"
      - "/relative"
    headers:
      X-Host: "{{to_upper(Host)}}"
    matchers:
      - type: status
        status: [200]
`)
	fs, _ := run(t, []string{srv.URL + "/base/"}, y)
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(paths)
	port := host[strings.LastIndex(host, ":")+1:]
	want := []string{"/base/admin/index-" + port, "/relative", "/root?h=" + host + "&s=http&p=/base/"}
	sort.Strings(want)
	if strings.Join(paths, "|") != strings.Join(want, "|") || len(fs) != 3 {
		t.Errorf("paths = %v\nwant    %v (findings %d)", paths, want, len(fs))
	}
	if hosts[0] != "127.0.0.1" {
		t.Errorf("X-Host = %q", hosts[0])
	}
}

func TestOZ004_SchemelessTargetAndDedup(t *testing.T) {
	srv := site()
	defer srv.Close()
	bare := strings.TrimPrefix(srv.URL, "http://")
	fs, st := run(t, []string{bare, bare, srv.URL}, tpl("bare", "http:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n"))
	if st.Targets != 2 || len(fs) != 2 {
		t.Errorf("targets=%d findings=%d", st.Targets, len(fs))
	}
}

func TestOZ004_ContextCancel(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	var tpls []*Template
	for i := 0; i < 20; i++ {
		tpls = append(tpls, mustParse(t, tpl(fmt.Sprintf("slow-%d", i), fmt.Sprintf("http:\n  - path: [\"{{BaseURL}}/%d\"]\n    matchers:\n      - type: status\n        status: [200]\n", i))))
	}
	col := &core.Collector{}
	e := newEngine(col)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.Execute(ctx, tpls, []string{srv.URL})
	if err == nil {
		t.Error("cancelled run must return the context error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("cancel took %v", d)
	}
}

func TestOZ004_GuardBlocksTargets(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	defer srv.Close()
	_, st := runWith(t, func(e *Engine) { e.Guard = func(string) error { return fmt.Errorf("denied") } }, []string{srv.URL},
		tpl("guarded", "http:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n"))
	if n.Load() != 0 || st.Targets != 0 || st.Errors != 1 {
		t.Errorf("guard bypassed: hits=%d targets=%d errors=%d", n.Load(), st.Targets, st.Errors)
	}
}

func TestOZ004_ErrorsCounted(t *testing.T) {
	_, st := run(t, []string{"http://127.0.0.1:1"}, tpl("conn-refused", "http:\n  - path: [\"{{BaseURL}}/\"]\n    matchers:\n      - type: status\n        status: [200]\n"))
	if st.Errors != 1 || len(st.ErrorSamples) != 1 || st.Requests != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestOZ004_ExtractorOnlyTemplate(t *testing.T) {
	srv := site()
	defer srv.Close()
	fs, _ := run(t, []string{srv.URL}, tpl("ext-only", `http:
  - path: ["{{BaseURL}}/"]
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ["version: ([0-9.]+)"]
`), tpl("ext-empty", `http:
  - path: ["{{BaseURL}}/"]
    extractors:
      - type: regex
        regex: ["nomatch([0-9]+)"]
        group: 1
`))
	if len(fs) != 1 || fs[0].ID != "ext-only" || fs[0].Extracted["version"][0] != "2.4.49" {
		t.Errorf("extractor-only: %+v", fs)
	}
}
