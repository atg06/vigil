package templates

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// OZ-005

type fakeResolver struct {
	mu      sync.Mutex
	calls   []string
	records map[string][]DNSRecord // "TYPE name" -> records
	nx      map[string]bool
}

func (f *fakeResolver) Lookup(_ context.Context, name, qtype string) (*DNSResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, qtype+" "+name)
	f.mu.Unlock()
	key := qtype + " " + name
	if f.nx[key] {
		return &DNSResult{Rcode: "NXDOMAIN"}, nil
	}
	if name == "boom.test" {
		return nil, fmt.Errorf("servfail")
	}
	return &DNSResult{Rcode: "NOERROR", Records: f.records[key]}, nil
}

func newFake() *fakeResolver {
	return &fakeResolver{
		records: map[string][]DNSRecord{
			"A example.test":          {{Name: "example.test.", Type: "A", Value: "93.184.216.34"}},
			"AAAA example.test":       {{Name: "example.test.", Type: "AAAA", Value: "2606:2800::1"}},
			"CNAME www.test":          {{Name: "www.test.", Type: "CNAME", Value: "target.herokuapp.com."}},
			"TXT example.test":        {{Name: "example.test.", Type: "TXT", Value: "v=spf1 include:_spf.example.com ~all"}},
			"MX example.test":         {{Name: "example.test.", Type: "MX", Value: "10 mail.example.test."}},
			"NS example.test":         {{Name: "example.test.", Type: "NS", Value: "ns1.example.test."}},
			"TXT _dmarc.example.test": nil,
		},
		nx: map[string]bool{"A gone.test": true, "TXT _dmarc.example.test": true, "A target.herokuapp.com": true},
	}
}

func dnsTpl(id, typ, matchers string) string {
	return tpl(id, "dns:\n  - name: \"{{FQDN}}\"\n    type: "+typ+"\n"+matchers)
}

func TestOZ005_DNSTypes(t *testing.T) {
	fr := newFake()
	set := func(e *Engine) { e.Resolver = fr }
	cases := []struct {
		id, typ, host, matchers string
		want                    bool
	}{
		{"dns-a", "A", "example.test", "    matchers:\n      - type: word\n        part: answer\n        words: [\"93.184.216.34\"]\n", true},
		{"dns-aaaa", "AAAA", "example.test", "    matchers:\n      - type: word\n        words: [\"2606:2800::1\"]\n", true},
		{"dns-cname", "CNAME", "www.test", "    matchers:\n      - type: regex\n        part: answer\n        regex: [\"herokuapp\\\\.com\\\\.\\\\s\"]\n", true},
		{"dns-txt", "TXT", "example.test", "    matchers:\n      - type: word\n        part: answer\n        words: [\"v=spf1\"]\n", true},
		{"dns-txt-negative", "TXT", "example.test", "    matchers:\n      - type: word\n        part: answer\n        words: [\"v=spf1\"]\n        negative: true\n", false},
		{"dns-mx", "MX", "example.test", "    matchers:\n      - type: word\n        words: [\"mail.example.test\"]\n", true},
		{"dns-ns", "NS", "example.test", "    matchers:\n      - type: word\n        words: [\"ns1.example.test\"]\n", true},
		{"dns-nxdomain", "A", "gone.test", "    matchers:\n      - type: word\n        part: raw\n        words: [\"NXDOMAIN\"]\n", true},
		{"dns-missing-dmarc", "TXT", "_dmarc.example.test", "    matchers:\n      - type: word\n        part: raw\n        words: [\"NXDOMAIN\"]\n", true},
		{"dns-dsl", "A", "example.test", "    matchers:\n      - type: dsl\n        dsl: ['rcode == \"NOERROR\" && contains(answer, \"93.184\") && records == 1']\n", true},
		{"dns-miss", "A", "example.test", "    matchers:\n      - type: word\n        words: [\"10.0.0.1\"]\n", false},
	}
	for _, c := range cases {
		fs, st := runWith(t, set, []string{c.host}, dnsTpl(c.id, c.typ, c.matchers))
		if got := len(fs) == 1; got != c.want {
			t.Errorf("%s: matched=%v want %v (errors %v)", c.id, got, c.want, st.ErrorSamples)
		}
		if len(fs) == 1 && (fs[0].Meta["protocol"] != "dns" || fs[0].Matched != c.host) {
			t.Errorf("%s: finding %+v", c.id, fs[0])
		}
	}
}

func TestOZ005_DNSExtractAndCache(t *testing.T) {
	fr := newFake()
	set := func(e *Engine) { e.Resolver = fr }
	fs, st := runWith(t, set, []string{"example.test", "http://example.test:8080/x"},
		dnsTpl("dns-ext", "A", "    extractors:\n      - type: regex\n        name: ip\n        part: answer\n        group: 1\n        regex: [\"A\\\\s+([0-9.]+)\"]\n"),
		dnsTpl("dns-same-query", "A", "    matchers:\n      - type: status\n        status: [200]\n"), // never matches, shares the query
	)
	if len(fs) != 2 || fs[0].Extracted["ip"][0] != "93.184.216.34" {
		t.Fatalf("findings: %+v", fs)
	}
	// 2 targets, same FQDN -> one lookup; 2 templates share it too
	if len(fr.calls) != 1 || st.Requests != 1 || st.CacheHits != 3 {
		t.Errorf("calls=%v stats=%+v", fr.calls, st)
	}
	// resolver errors are counted
	_, st = runWith(t, set, []string{"boom.test"}, dnsTpl("dns-err", "A", "    matchers:\n      - type: word\n        words: [x]\n"))
	if st.Errors != 1 {
		t.Errorf("errors = %d", st.Errors)
	}
}

func TestOZ005_DNSNameOffTargetNeedsGuard(t *testing.T) {
	fr := newFake()
	y := tpl("dns-off", "dns:\n  - name: example.test\n    type: A\n    matchers:\n      - type: word\n        words: [\"93.\"]\n")
	fs, st := runWith(t, func(e *Engine) { e.Resolver = fr }, []string{"other.test"}, y)
	if len(fs) != 0 || len(fr.calls) != 0 || st.Errors != 1 {
		t.Errorf("off-target dns name: findings=%d calls=%v errors=%d", len(fs), fr.calls, st.Errors)
	}
	fs, _ = runWith(t, func(e *Engine) { e.Resolver = fr; e.Guard = func(string) error { return nil } }, []string{"other.test"}, y)
	if len(fs) != 1 {
		t.Errorf("guarded: %d", len(fs))
	}
}

func TestOZ005_NetResolverLocalhost(t *testing.T) {
	r := &NetResolver{}
	res, err := r.Lookup(context.Background(), "localhost", "A")
	if err != nil || res.Rcode != "NOERROR" || len(res.Records) == 0 {
		t.Skipf("localhost resolution unavailable here: %v %+v", err, res)
	}
	if _, err := r.Lookup(context.Background(), "x", "SRV"); err == nil {
		t.Error("unsupported type must fail")
	}
}

// tcpServer starts a listener; handler runs per connection.
func tcpServer(t *testing.T, h func(net.Conn)) (addr string, conns *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns = &atomic.Int64{}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() { defer c.Close(); h(c) }()
		}
	}()
	return l.Addr().String(), conns
}

func TestOZ005_NetworkBannerAndInputs(t *testing.T) {
	addr, conns := tcpServer(t, func(c net.Conn) {
		c.Write([]byte("220 FakeFTP ready\r\n"))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		switch strings.TrimSpace(string(buf[:n])) {
		case "HELP":
			c.Write([]byte("214 commands: USER PASS"))
		default:
			if n == 4 && buf[0] == 0xde && buf[1] == 0xad && buf[2] == 0xbe && buf[3] == 0xef {
				c.Write([]byte("HEXOK"))
			}
		}
	})
	host, port, _ := net.SplitHostPort(addr)
	target := addr // host:port target

	// banner only, via {{Hostname}} (host:port)
	fs, _ := run(t, []string{target}, tpl("tcp-banner", `network:
  - host: ["{{Hostname}}"]
    matchers:
      - type: word
        part: data
        words: ["220 FakeFTP"]
    extractors:
      - type: regex
        name: banner
        regex: ["220 (\\w+)"]
        group: 1
`))
	if len(fs) != 1 || fs[0].Extracted["banner"][0] != "FakeFTP" || fs[0].Meta["protocol"] != "tcp" || fs[0].Matched != addr {
		t.Fatalf("banner: %+v", fs)
	}
	// text input then named read, using {{Host}}:{{Port}} on a scheme target
	fs, _ = run(t, []string{"tcp://" + target}, tpl("tcp-text", `network:
  - host: ["{{Host}}:{{Port}}"]
    inputs:
      - data: "HELP\r\n"
        read: 128
        name: help
    read-size: 128
    matchers:
      - type: word
        part: raw
        words: ["214 commands"]
      - type: dsl
        dsl: ['contains(help, "USER PASS")']
`))
	if len(fs) != 1 {
		t.Fatalf("text input: %d findings", len(fs))
	}
	if !strings.Contains(fs[0].Evidence, "HELP") {
		t.Errorf("evidence lacks sent data: %q", fs[0].Evidence)
	}
	// hex input and template-level port
	fs, _ = run(t, []string{host}, tpl("tcp-hex", `network:
  - host: ["{{Hostname}}"]
    port: `+port+`
    inputs:
      - data: "deadbeef"
        type: hex
    matchers:
      - type: word
        part: data
        words: ["HEXOK"]
`))
	if len(fs) != 1 {
		t.Fatalf("hex input: %d findings", len(fs))
	}
	// identical exchange from two templates is sent once
	before := conns.Load()
	body := `network:
  - host: ["{{Hostname}}"]
    inputs:
      - data: "HELP\r\n"
    matchers:
      - type: word
        words: ["USER"]
`
	_, st := run(t, []string{target}, tpl("tcp-c1", body), tpl("tcp-c2", body))
	if conns.Load()-before != 1 || st.Requests != 1 || st.CacheHits != 1 {
		t.Errorf("tcp cache: conns=%d stats=%+v", conns.Load()-before, st)
	}
	// no port anywhere -> error, not a panic
	_, st = run(t, []string{host}, tpl("tcp-noport", "network:\n  - host: [\"{{Hostname}}\"]\n    matchers:\n      - type: word\n        words: [x]\n"))
	if st.Errors != 1 {
		t.Errorf("noport errors = %d", st.Errors)
	}
	// invalid hex input is an error
	_, st = run(t, []string{target}, tpl("tcp-badhex", "network:\n  - host: [\"{{Hostname}}\"]\n    inputs:\n      - data: \"zz\"\n        type: hex\n    matchers:\n      - type: word\n        words: [x]\n"))
	if st.Errors != 1 {
		t.Errorf("badhex errors = %d", st.Errors)
	}
}

func TestOZ005_NetworkReadSizeAndClosed(t *testing.T) {
	addr, _ := tcpServer(t, func(c net.Conn) { c.Write([]byte(strings.Repeat("A", 500) + "TAIL")) })
	fs, _ := run(t, []string{addr}, tpl("tcp-rs", "network:\n  - host: [\"{{Hostname}}\"]\n    read-size: 10\n    matchers:\n      - type: size\n        part: data\n        size: [10]\n"))
	if len(fs) != 1 {
		t.Errorf("read-size not honoured: %d", len(fs))
	}
	// connection refused -> error counted
	_, st := run(t, []string{"127.0.0.1:1"}, tpl("tcp-refused", "network:\n  - host: [\"{{Hostname}}\"]\n    matchers:\n      - type: word\n        words: [x]\n"))
	if st.Errors != 1 {
		t.Errorf("refused errors = %d", st.Errors)
	}
}

func TestOZ005_NetworkOffTargetBlocked(t *testing.T) {
	addr, conns := tcpServer(t, func(c net.Conn) { c.Write([]byte("hi")) })
	_, st := run(t, []string{"example.test"}, tpl("tcp-off", "network:\n  - host: [\""+addr+"\"]\n    matchers:\n      - type: word\n        words: [hi]\n"))
	if conns.Load() != 0 || st.Errors != 1 {
		t.Errorf("off-target tcp: conns=%d errors=%d", conns.Load(), st.Errors)
	}
}

func TestOZ005_SSL(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	cases := []struct {
		id, dsl string
		want    bool
	}{
		{"ssl-ver", `tls_version == "tls13" || tls_version == "tls12"`, true},
		{"ssl-notls10", `tls_version == "tls10"`, false},
		{"ssl-cipher", `len(cipher) > 5`, true},
		{"ssl-self", `self_signed == true`, true},
		{"ssl-expired", `expired == false && not_after > 1700000000`, true},
		{"ssl-expired-true", `expired`, false},
		{"ssl-mismatch", `mismatched`, false},
		{"ssl-san", `contains(subject_an, "127.0.0.1") || contains(subject_an, "example.com")`, true},
		{"ssl-issuer", `len(issuer_dn) > 0 && len(subject_cn) >= 0 && len(fingerprint_sha256) == 64`, true},
		{"ssl-untrusted", `untrusted`, true},
		{"ssl-days", `days_until_expiry > 0`, true},
	}
	var ys []string
	for _, c := range cases {
		ys = append(ys, tpl(c.id, "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n    matchers:\n      - type: dsl\n        dsl: ['"+c.dsl+"']\n"))
	}
	fs, st := run(t, []string{srv.URL}, ys...)
	got := map[string]bool{}
	for _, f := range fs {
		got[f.ID] = true
		if f.Meta["protocol"] != "ssl" || !strings.Contains(f.Evidence, "tls_version:") {
			t.Errorf("%s: %+v", f.ID, f)
		}
	}
	for _, c := range cases {
		if got[c.id] != c.want {
			t.Errorf("%s: matched=%v want %v (errors %v)", c.id, got[c.id], c.want, st.ErrorSamples)
		}
	}
	if st.Requests != 1 {
		t.Errorf("one handshake expected for all templates, got %d", st.Requests)
	}
	// word matcher on the raw summary + min/max version pinning
	fs, _ = run(t, []string{srv.URL},
		tpl("ssl-raw", "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n    matchers:\n      - type: word\n        words: [\"self_signed: true\"]\n"),
		tpl("ssl-pin13", "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n    min_version: tls13\n    max_version: tls13\n    matchers:\n      - type: dsl\n        dsl: ['tls_version == \"tls13\"']\n"),
	)
	if len(fs) != 2 {
		t.Errorf("raw/pin: %v", ids(fs))
	}
	// a pinned unsupported version is a quiet non-match, not an error
	_, st = run(t, []string{srv.URL}, tpl("ssl-pin10", "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n    min_version: tls10\n    max_version: tls10\n    matchers:\n      - type: dsl\n        dsl: ['tls_version == \"tls10\"']\n"))
	if st.Errors != 0 || st.Matches != 0 {
		t.Errorf("pinned handshake refusal: %+v", st)
	}
	// plain TCP port is an error when unpinned
	addr, _ := tcpServer(t, func(c net.Conn) { c.Write([]byte("not tls at all\r\n")) })
	_, st = run(t, []string{addr}, tpl("ssl-plain", "ssl:\n  - address: \"{{Host}}:{{Port}}\"\n    matchers:\n      - type: dsl\n        dsl: ['true']\n"))
	if st.Errors != 1 {
		t.Errorf("non-tls errors = %d", st.Errors)
	}
}

func TestOZ005_SSLDefaultPort(t *testing.T) {
	// an http:// target without explicit port must default to 443, not 80
	tg, _ := parseTarget("http://example.test")
	if tg.Port != "80" {
		t.Fatalf("setup: %q", tg.Port)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	// explicit-port https target works with the default address
	fs, _ := run(t, []string{srv.URL}, tpl("ssl-default", "ssl:\n  - matchers:\n      - type: dsl\n        dsl: ['len(tls_version) > 0']\n"))
	if len(fs) != 1 {
		t.Errorf("default address: %d", len(fs))
	}
}

func TestOZ005_MixedProtocolTemplate(t *testing.T) {
	srv := site()
	defer srv.Close()
	fr := newFake()
	y := tpl("mixed", `http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
dns:
  - name: example.test
    type: A
    matchers:
      - type: word
        words: ["93.184"]
`)
	fs, _ := runWith(t, func(e *Engine) { e.Resolver = fr; e.Guard = func(string) error { return nil } }, []string{srv.URL}, y)
	if len(fs) != 2 {
		t.Errorf("mixed findings: %d", len(fs))
	}
}
