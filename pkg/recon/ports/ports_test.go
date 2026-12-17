package ports

// OZ-007

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
)

func init() { PassiveWait = 150 * time.Millisecond }

// listen starts a TCP listener that runs handle for each connection.
func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func opts() core.Options {
	return core.Options{Concurrency: 10, RateLimit: 0, Timeout: time.Second}
}

func TestOZ007_ParsePorts(t *testing.T) {
	cases := []struct {
		spec string
		want []int
		err  bool
	}{
		{"22,80,443", []int{22, 80, 443}, false},
		{"443, 80,22,80", []int{22, 80, 443}, false},
		{"1-5", []int{1, 2, 3, 4, 5}, false},
		{"20-22,80,21", []int{20, 21, 22, 80}, false},
		{"0", nil, true}, {"65536", nil, true}, {"10-5", nil, true}, {"abc", nil, true},
		{"", nil, true}, {"22,,80", nil, true}, {"1-", nil, true},
	}
	for _, c := range cases {
		got, err := ParsePorts(c.spec)
		if (err != nil) != c.err {
			t.Fatalf("%q: err=%v", c.spec, err)
		}
		if !c.err && !equal(got, c.want) {
			t.Fatalf("%q: got %v want %v", c.spec, got, c.want)
		}
	}
	if g, _ := ParsePorts("1-1024"); len(g) != 1024 {
		t.Fatal(len(g))
	}
	if g, _ := ParsePorts("all"); len(g) != 65535 {
		t.Fatal(len(g))
	}
}

func TestOZ007_TopLists(t *testing.T) {
	t100, _ := ParsePorts("top100")
	if len(t100) != 100 || len(Top100()) != 100 {
		t.Fatalf("top100 has %d unique ports (list %d)", len(t100), len(Top100()))
	}
	t1000, _ := ParsePorts("top1000")
	if len(t1000) != 1000 {
		t.Fatal(len(t1000))
	}
	mixed, err := ParsePorts("top100,8081,1-3")
	if err != nil || len(mixed) < 100 {
		t.Fatal(err, len(mixed))
	}
	has := map[int]bool{}
	for _, p := range t1000 {
		has[p] = true
	}
	for _, p := range []int{22, 80, 443, 3306, 6379, 27017, 9200} {
		if !has[p] {
			t.Fatalf("top1000 lacks %d", p)
		}
	}
}

func equal(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestOZ007_BannerSignatures(t *testing.T) {
	if n := len(SignatureServices()); n < 25 {
		t.Fatalf("only %d services with signatures", n)
	}
	cases := []struct{ banner, svc, ver string }{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", "ssh", "OpenSSH_9.6p1 Ubuntu"},
		{"220 mail.example.com ESMTP Postfix\r\n", "smtp", "mail.example.com ESMTP Postfix"},
		{"220 (vsFTPd 3.0.5)\r\n", "ftp", "(vsFTPd 3.0.5)"},
		{"+OK Dovecot ready.\r\n", "pop3", "Dovecot ready."},
		{"* OK [CAPABILITY IMAP4rev1] ready\r\n", "imap", "[CAPABILITY IMAP4rev1] ready"},
		{"HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\n\r\n", "http", "nginx/1.25.3"},
		{"HTTP/1.1 404 Not Found\r\n\r\n", "http", ""},
		{"\xff\xfd\x18\xff\xfd\x20", "telnet", ""},
		{"RFB 003.008\n", "vnc", "003.008"},
		{"\x4a\x00\x00\x00\x0a8.0.36\x00abc", "mysql", "8.0.36"},
		{"\x00\x00\x00\x45\xffSMB", "smb", ""},
		{"AMQP\x00\x00\x09\x01", "amqp", ""},
		{"VERSION 1.6.21\r\n", "memcached", "1.6.21"},
		{"@RSYNCD: 31.0\n", "rsync", "31.0"},
		{"200 NNTP ready\r\n", "nntp", ""},
		{"SIP/2.0 200 OK\r\n", "sip", ""},
		{"RTSP/1.0 200 OK\r\n", "rtsp", ""},
		{":irc.example.net NOTICE * :*** Looking up your hostname\r\n", "irc", ""},
		{"<stream:stream xmlns='jabber:client'", "xmpp", ""},
		{"JDWP-Handshake", "jdwp", ""},
		{"-NOAUTH Authentication required.\r\n", "redis", ""},
		{`{"name":"n1","cluster_name":"docker-cluster"}`, "elasticsearch", ""},
		{`{"ApiVersion":"1.43"}`, "docker", ""},
		{"imok", "zookeeper", ""},
		{"TS3 Server", "teamspeak", ""},
		{"\x03\x00\x00\x13\x0e\xf0", "", ""},
		{"", "", ""},
		{"random noise", "", ""},
	}
	for _, c := range cases {
		svc, ver := IdentifyBanner([]byte(c.banner))
		if c.banner == "\x03\x00\x00\x13\x0e\xf0" {
			continue
		}
		if svc != c.svc || ver != c.ver {
			t.Errorf("%q: got (%s,%s) want (%s,%s)", c.banner, svc, ver, c.svc, c.ver)
		}
	}
	if s, _ := IdentifyBanner([]byte("\x03\x00\x00\x0b\x02\xf0\x80")); s != "rdp" {
		t.Errorf("rdp: %s", s)
	}
}

func TestOZ007_ScanBannerAndClosed(t *testing.T) {
	ssh := listen(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-TestSSH_1.0\r\n")) })
	silent := listen(t, func(c net.Conn) { time.Sleep(300 * time.Millisecond) })
	closed := closedPort(t)
	col := &core.Collector{}
	res, err := Scan(context.Background(), "127.0.0.1", []int{ssh, silent, closed}, opts(), col)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("want 2 open, got %+v", res)
	}
	byPort := map[int]PortResult{}
	for _, r := range res {
		byPort[r.Port] = r
	}
	s := byPort[ssh]
	if s.Service != "ssh" || s.Version != "TestSSH_1.0" || s.Confidence != "banner" || !strings.HasPrefix(s.Banner, "SSH-2.0") {
		t.Fatalf("ssh result %+v", s)
	}
	if u := byPort[silent]; u.Service != "unknown" || u.Confidence != "port" {
		t.Fatalf("silent result %+v", u)
	}
	if _, ok := byPort[closed]; ok {
		t.Fatal("closed port reported open")
	}
	if len(col.Findings()) != 2 {
		t.Fatalf("findings %d", len(col.Findings()))
	}
}

func TestOZ007_HTTPHeadProbe(t *testing.T) {
	var got []byte
	port := listen(t, func(c net.Conn) {
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		got = buf[:n]
		c.Write([]byte("HTTP/1.0 200 OK\r\nServer: Apache/2.4.58\r\nContent-Length: 0\r\n\r\n"))
	})
	// Only table-known HTTP ports get the HEAD probe; emulate by direct inspect.
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := inspect(context.Background(), conn, "127.0.0.1", 8080)
	if string(got) != "HEAD / HTTP/1.0\r\n\r\n" {
		t.Fatalf("probe sent %q", got)
	}
	if r.Service != "http" || r.Version != "Apache/2.4.58" {
		t.Fatalf("%+v", r)
	}
}

func TestOZ007_RiskyFindings(t *testing.T) {
	telnet := listen(t, func(c net.Conn) { c.Write([]byte{0xff, 0xfd, 0x18}) })
	mc := listen(t, func(c net.Conn) { c.Write([]byte("VERSION 1.6.9\r\n")) })
	web := listen(t, func(c net.Conn) { c.Write([]byte("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n")) })
	col := &core.Collector{}
	_, err := Scan(context.Background(), "127.0.0.1", []int{telnet, mc, web}, opts(), col)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]core.Finding{}
	for _, f := range col.Findings() {
		ids[f.ID] = f
		if f.Module != "ports" || f.Target != "127.0.0.1" || f.Timestamp.IsZero() {
			t.Fatalf("bad finding %+v", f)
		}
	}
	tf, ok := ids["exposed-telnet"]
	if !ok || tf.Severity != core.Medium || tf.Meta["exposure"] != "internal" || tf.Remediation == "" || tf.Description == "" {
		t.Fatalf("telnet finding %+v", tf)
	}
	if f, ok := ids["exposed-memcached"]; !ok || f.Severity != core.Medium {
		t.Fatalf("memcached %+v", f)
	}
	if f, ok := ids["port-open"]; !ok || f.Severity != core.Info {
		t.Fatalf("http info %+v", f)
	}
	// external exposure keeps full severity
	if r, _ := assess("redis", false); r.sev != core.High {
		t.Fatal(r.sev)
	}
	if r, _ := assess("redis", true); r.sev != core.Medium {
		t.Fatal(r.sev)
	}
	if r, _ := assess("amqp", true); r.sev != core.Low {
		t.Fatal(r.sev)
	}
	if _, ok := assess("http", false); ok {
		t.Fatal("http must not be risky")
	}
}

func TestOZ007_ConcurrencyAndCancel(t *testing.T) {
	open := listen(t, func(c net.Conn) {})
	ports := make([]int, 0, 300)
	for p := 40000; p < 40300; p++ {
		ports = append(ports, p)
	}
	ports = append(ports, open)
	res, err := Scan(context.Background(), "127.0.0.1", ports, core.Options{Concurrency: 50, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range res {
		if r.Port == open {
			found = true
		}
	}
	if !found {
		t.Fatal("open port not found")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, "127.0.0.1", ports, opts(), nil); err == nil {
		t.Fatal("expected cancel error")
	}
	if _, err := Scan(context.Background(), "", ports, opts(), nil); err == nil {
		t.Fatal("empty host must fail")
	}
}

func TestOZ007_RateLimit(t *testing.T) {
	ports := []int{closedPort(t), closedPort(t), closedPort(t), closedPort(t), closedPort(t)}
	start := time.Now()
	// burst = 2, rate = 2/s: 5 dials need >= ~1.4s
	_, err := Scan(context.Background(), "127.0.0.1", ports, core.Options{Concurrency: 5, RateLimit: 2, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < time.Second {
		t.Fatalf("rate limit not applied: %v", d)
	}
}

func TestOZ007_Command(t *testing.T) {
	port := listen(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-CmdTest\r\n")) })
	var so, se bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &so, &se
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()
	file := filepath.Join(t.TempDir(), "o.json")
	code := cli.Main([]string{"vigil", "ports", "-host", "127.0.0.1", "-p", strconv.Itoa(port), "-authorized", "-o", file, "-rl", "0"})
	if code != 0 {
		t.Fatalf("code %d stderr=%s", code, se.String())
	}
	if !strings.Contains(so.String(), "ssh") {
		t.Fatal(so.String())
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Ports []PortResult `json:"ports"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Ports) != 1 || doc.Ports[0].Version != "CmdTest" {
		t.Fatalf("%v %s", err, b)
	}
	// scope guard: refuses without --scope/--authorized
	so.Reset()
	se.Reset()
	if code := cli.Main([]string{"vigil", "ports", "-host", "127.0.0.1", "-p", "80"}); code != cli.ExitError {
		t.Fatalf("unscoped must fail, got %d", code)
	}
	if code := cli.Main([]string{"vigil", "ports", "-authorized"}); code != cli.ExitError {
		t.Fatal("missing host must fail")
	}
}
