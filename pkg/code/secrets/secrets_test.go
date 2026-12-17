package secrets

// OZ-012 tests. All "secrets" are fake and assembled from parts at runtime.

import (
	"bytes"
	"context"
	"fmt"
	"github.com/atg06/vigil/pkg/cli"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/vigil/pkg/core"
)

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func rnd(n int, seed int64, alphabet string) string {
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

func scan(t *testing.T, root string, cfg Config) ([]core.Finding, *Stats) {
	t.Helper()
	col := &core.Collector{}
	st, err := Scan(context.Background(), root, cfg, col)
	if err != nil {
		t.Fatal(err)
	}
	return col.Findings(), st
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOZ012_RuleCount(t *testing.T) {
	if n := len(Rules()); n < 45 {
		t.Fatalf("want >=45 rules, got %d", n)
	}
	ids := map[string]bool{}
	for _, r := range Rules() {
		if r.ID == "" || r.Name == "" || r.Pattern == "" || ids[r.ID] {
			t.Fatalf("bad/duplicate rule %q", r.ID)
		}
		ids[r.ID] = true
	}
	if _, err := NewScanner(nil); err != nil {
		t.Fatal(err)
	}
}

func TestOZ012_Entropy(t *testing.T) {
	if Entropy("aaaa") != 0 {
		t.Fatal()
	}
	if e := Entropy("abcd"); e < 1.99 || e > 2.01 {
		t.Fatal(e)
	}
	if Entropy(rnd(40, 1, alnum)) < 4 {
		t.Fatal("random string should be high entropy")
	}
	if Mask("abcdefghij") != "abcd****" || Mask("ab") != "****" {
		t.Fatal(Mask("abcdefghij"))
	}
}

func TestOZ012_Placeholders(t *testing.T) {
	for _, v := range []string{"AKIAIOSFODNN7EXAMPLE", "your_api_key_here", "<token>", "xxxxxxxxxxxx", "${SECRET}", "aaaaaaaa", "changeme123"} {
		if !IsPlaceholder(v) {
			t.Errorf("%q should be placeholder", v)
		}
	}
	if IsPlaceholder("Zq8vL2nR5xT9") {
		t.Fatal("real-looking value flagged")
	}
}

func TestOZ012_RulesDetect(t *testing.T) {
	cases := map[string]string{
		"aws-access-key":          "id = AKIA" + "QWERTYUIOP234567",
		"aws-secret-key":          `aws_secret_access_key = "` + rnd(40, 2, alnum+"/+") + `"`,
		"github-pat":              "tok: gh" + "p_" + rnd(36, 3, alnum),
		"github-oauth":            "gh" + "o_" + rnd(36, 4, alnum),
		"github-app-token":        "gh" + "s_" + rnd(36, 5, alnum),
		"github-fine-grained-pat": "github" + "_pat_" + rnd(82, 6, alnum+"_"),
		"gitlab-pat":              "gl" + "pat-" + rnd(20, 7, alnum+"_-"),
		"slack-token":             "x" + "oxb-" + "1234567890-" + rnd(24, 8, alnum),
		"slack-webhook":           "https://hooks." + "slack.com/services/T" + rnd(8, 9, "ABCDEFGH") + "/B" + rnd(8, 10, "ABCDEFGH") + "/" + rnd(24, 11, alnum),
		"stripe-live-key":         "s" + "k_live_" + rnd(28, 12, alnum),
		"stripe-restricted-key":   "r" + "k_live_" + rnd(28, 13, alnum),
		"google-api-key":          "AI" + "za" + rnd(35, 14, alnum+"_-"),
		"gcp-service-account":     `{"type": "service` + `_account", "project_id": "demo"}`,
		"azure-storage-key":       "DefaultEndpointsProtocol=https;AccountName=demo;Account" + "Key=" + rnd(86, 15, alnum+"+/") + "==",
		"twilio-api-key":          "S" + "K" + rnd(32, 16, "0123456789abcdef"),
		"sendgrid-key":            "S" + "G." + rnd(22, 17, alnum) + "." + rnd(43, 18, alnum),
		"mailgun-key":             "ke" + "y-" + rnd(32, 19, "0123456789abcdef"),
		"npm-token":               "np" + "m_" + rnd(36, 20, alnum),
		"pypi-token":              "py" + "pi-AgEIcHlwaS5vcmc" + rnd(60, 21, alnum+"_-"),
		"discord-bot-token":       "M" + rnd(24, 22, alnum) + "." + rnd(6, 23, alnum) + "." + rnd(30, 24, alnum+"_-"),
		"discord-webhook":         "https://discord" + ".com/api/webhooks/123456789012345678/" + rnd(64, 25, alnum+"_-"),
		"telegram-bot-token":      "123456789:" + "AA" + rnd(33, 26, alnum+"_-"),
		"openai-key":              "s" + "k-proj-" + rnd(48, 27, alnum+"_-"),
		"anthropic-key":           "s" + "k-ant-api03-" + rnd(90, 28, alnum+"_-"),
		"huggingface-token":       "h" + "f_" + rnd(34, 29, alnum),
		"shopify-access-token":    "shp" + "at_" + rnd(32, 30, "0123456789abcdef"),
		"square-access-token":     "sq0" + "atp-" + rnd(22, 31, alnum+"_-"),
		"paypal-braintree-token":  "access_token" + "$production$" + rnd(16, 32, "0123456789abcdefghijklmnopqrstuvwxyz") + "$" + rnd(32, 33, "0123456789abcdef"),
		"heroku-api-key":          `HEROKU_API_KEY = "12ab34cd-56ef-78a9-b0c1-d2e3f4a5b6c7"`,
		"digitalocean-pat":        "do" + "p_v1_" + rnd(64, 34, "0123456789abcdef"),
		"datadog-key":             `DATADOG_API_KEY="` + rnd(32, 35, "0123456789abcdef") + `"`,
		"newrelic-key":            "NR" + "AK-" + rnd(27, 36, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
		"jwt":                     "ey" + "J" + rnd(20, 37, alnum) + ".ey" + "J" + rnd(20, 38, alnum) + "." + rnd(30, 39, alnum),
		"age-secret-key":          "AGE-SECRET" + "-KEY-1" + rnd(58, 40, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"),
		"private-key-rsa":         "-----BEGIN " + "RSA PRIVATE KEY-----",
		"private-key-ec":          "-----BEGIN " + "EC PRIVATE KEY-----",
		"private-key-openssh":     "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
		"private-key-pgp":         "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
		"private-key-dsa":         "-----BEGIN " + "DSA PRIVATE KEY-----",
		"private-key-pkcs8":       "-----BEGIN " + "PRIVATE KEY-----",
		"conn-sql":                "DATABASE_URL=postgres://app:" + rnd(14, 41, alnum) + "@db.internal:5432/app",
		"conn-mongodb":            "uri: mongodb+srv://svc:" + rnd(14, 42, alnum) + "@cluster0.example.net/db",
		"conn-broker":             "BROKER=amqp://guest:" + rnd(14, 43, alnum) + "@mq.internal:5672",
		"basic-auth-url":          "curl https://deploy:" + rnd(14, 44, alnum) + "@repo.internal/pkg.tgz",
		"generic-secret":          `db_password = "` + rnd(16, 45, alnum) + `"`,
	}
	sc, _ := NewScanner(nil)
	for id, line := range cases {
		found := false
		for _, h := range sc.ScanLine(line) {
			if h.Rule.ID == id {
				found = true
			}
		}
		if !found {
			t.Errorf("rule %s did not match %q", id, line)
		}
	}
	// every built-in rule except a few secondary ones is covered by a case
	covered := 0
	for _, r := range Rules() {
		if _, ok := cases[r.ID]; ok {
			covered++
		}
	}
	if covered < 45 {
		t.Fatalf("only %d rules covered", covered)
	}
}

func TestOZ012_ScanDirEndToEnd(t *testing.T) {
	root := t.TempDir()
	secret := "gh" + "p_" + rnd(36, 50, alnum)
	write(t, root, "src/app.go", "package x\n\nvar token = \""+secret+"\"\n")
	write(t, root, "node_modules/lib/a.js", "k='"+secret+"'")
	write(t, root, "vendor/b.go", "k='"+secret+"'")
	write(t, root, ".git/config", secret)
	write(t, root, "bin.dat", "\x00\x01\x02"+secret)
	write(t, root, "big.txt", secret+strings.Repeat("a\n", 1100000))
	write(t, root, "allowed.txt", "key = "+secret+" // vigil:allow\n")
	write(t, root, "doc.md", "AWS key: AKIAIOSFODNN7EXAMPLE and password = \"your_password_here\"\n")
	write(t, root, "ignored/x.txt", secret)
	write(t, root, "skip.log", secret)
	write(t, root, ".vigilignore", "# comment\nignored/\n*.log\n")

	fl, st := scan(t, root, Config{})
	if len(fl) != 1 {
		for _, f := range fl {
			t.Logf("%s %s", f.ID, f.Matched)
		}
		t.Fatalf("want 1 finding, got %d", len(fl))
	}
	f := fl[0]
	if f.Module != "secrets" || f.Matched != "src/app.go:3" || f.ID != "secret-github-pat" || f.Severity != core.Critical {
		t.Fatalf("%+v", f)
	}
	if strings.Contains(f.Evidence, secret) || strings.Contains(f.Evidence, secret[:10]) || !strings.Contains(f.Evidence, "ghp_****") {
		t.Fatalf("secret not masked: %q", f.Evidence)
	}
	if f.Extracted["secret"][0] != "ghp_****" {
		t.Fatal(f.Extracted)
	}
	if st.Skipped < 2 || st.Files < 2 {
		t.Fatalf("%+v", st)
	}
}

func TestOZ012_LowEntropyGenericSkipped(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.py", `password = "aaaaaaaabbbbbbbb"`+"\n"+`api_key = "abababababababab"`+"\n")
	fl, _ := scan(t, root, Config{})
	if len(fl) != 0 {
		t.Fatalf("got %d", len(fl))
	}
}

func TestOZ012_SingleFileAndExtraIgnore(t *testing.T) {
	root := t.TempDir()
	line := `secret_token = "` + rnd(24, 60, alnum) + `"` + "\n"
	write(t, root, "one.env", line)
	write(t, root, "two.env", line)
	fl, _ := scan(t, filepath.Join(root, "one.env"), Config{})
	if len(fl) != 1 || fl[0].Matched != "one.env:1" {
		t.Fatalf("%+v", fl)
	}
	fl, _ = scan(t, root, Config{Ignore: []string{"two.env"}})
	if len(fl) != 1 || fl[0].Matched != "one.env:1" {
		t.Fatalf("%+v", fl)
	}
}

func TestOZ012_ManyFilesConcurrent(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 200; i++ {
		write(t, root, fmt.Sprintf("d%d/f%d.txt", i%10, i), "np"+"m_"+rnd(36, int64(i), alnum)+"\n")
	}
	fl, st := scan(t, root, Config{Concurrency: 8})
	if len(fl) != 200 || st.Files != 200 {
		t.Fatalf("%d %d", len(fl), st.Files)
	}
}

func TestOZ012_IgnoreMatcher(t *testing.T) {
	ig := &Ignore{}
	for _, p := range []string{"*.log", "build/", "/root.txt", "docs/**/secret.txt", "!keep.log", "a/b.txt"} {
		ig.Add(p)
	}
	yes := []string{"x.log", "sub/x.log", "build/out.bin", "pkg/build/y", "root.txt", "docs/a/b/secret.txt", "docs/secret.txt", "a/b.txt"}
	no := []string{"keep.log", "sub/root.txt", "other/b.txt", "src/main.go"}
	for _, p := range yes {
		if !ig.Match(p, false) {
			t.Errorf("%s should be ignored", p)
		}
	}
	for _, p := range no {
		if ig.Match(p, false) {
			t.Errorf("%s should not be ignored", p)
		}
	}
}

func TestOZ012_GitHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	g := func(args ...string) {
		t.Helper()
		full := append([]string{"-C", root, "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	g("init", "-q")
	secret := "s" + "k_live_" + rnd(28, 70, alnum)
	write(t, root, "pay.txt", "hello\nkey = "+secret+"\n")
	g("add", ".")
	g("commit", "-q", "-m", "add")
	write(t, root, "pay.txt", "hello\n")
	g("commit", "-q", "-am", "remove")

	fl, st := scan(t, root, Config{GitHistory: true})
	if st.GitSkip || st.Commits != 2 {
		t.Fatalf("%+v", st)
	}
	if len(fl) != 1 {
		t.Fatalf("want 1 (history only), got %d", len(fl))
	}
	f := fl[0]
	if f.Meta["commit"] == "" || !strings.HasPrefix(f.Matched, "pay.txt:2@") || strings.Contains(f.Evidence, secret) {
		t.Fatalf("%+v", f)
	}
	// not a repo -> skipped quietly
	plain := t.TempDir()
	_, st = scan(t, plain, Config{GitHistory: true})
	if !st.GitSkip {
		t.Fatal("expected GitSkip")
	}
}

func TestOZ012_CancelledContext(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.txt", "x")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, root, Config{}, &core.Collector{}); err == nil {
		t.Fatal("expected context error")
	}
}

func TestOZ012_CLI(t *testing.T) {
	var out, errb bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &out, &errb
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()

	root := t.TempDir()
	secret := "gh" + "p_" + rnd(36, 80, alnum)
	write(t, root, "a.txt", "x = "+secret+"\n")
	jsonOut := filepath.Join(t.TempDir(), "o.json")
	if code := cli.Main([]string{"vigil", "secrets", "-path", root, "-o", jsonOut, "-silent"}); code != cli.ExitFindings {
		t.Fatalf("exit %d %s", code, errb.String())
	}
	b, _ := os.ReadFile(jsonOut)
	if strings.Contains(string(b)+out.String(), secret) || !strings.Contains(out.String(), "ghp_****") {
		t.Fatal("secret leaked or not masked: " + out.String())
	}
	if code := cli.Main([]string{"vigil", "secrets", "-path", filepath.Join(root, "nope")}); code != cli.ExitError {
		t.Fatalf("exit %d", code)
	}
	empty := t.TempDir()
	if code := cli.Main([]string{"vigil", "secrets", "-path", empty, "-silent"}); code != cli.ExitClean {
		t.Fatalf("exit %d", code)
	}
}
