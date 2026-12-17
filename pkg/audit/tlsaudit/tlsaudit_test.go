package tlsaudit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"github.com/atg06/vigil/pkg/cli"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

type certSpec struct {
	dns        []string
	ips        []net.IP
	notBefore  time.Time
	notAfter   time.Time
	rsaBits    int
	sigAlg     x509.SignatureAlgorithm
	selfSigned bool
	ca         *tls.Certificate // issuer when !selfSigned
}

// OZ-010 helper: build a throw-away certificate.
func mkCert(t *testing.T, s certSpec) tls.Certificate {
	t.Helper()
	if s.rsaBits == 0 {
		s.rsaBits = 2048
	}
	if s.notBefore.IsZero() {
		s.notBefore = time.Now().Add(-time.Hour)
	}
	if s.notAfter.IsZero() {
		s.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	key, err := rsa.GenerateKey(rand.Reader, s.rsaBits)
	if err != nil {
		t.Skipf("cannot generate %d-bit key: %v", s.rsaBits, err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "leaf.test"},
		NotBefore: s.notBefore, NotAfter: s.notAfter, DNSNames: s.dns, IPAddresses: s.ips,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: s.sigAlg,
	}
	parent, signer := tpl, any(key)
	if s.ca != nil {
		parent, _ = x509.ParseCertificate(s.ca.Certificate[0])
		signer = s.ca.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Skipf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func runAudit(t *testing.T, addr string) (*Report, []core.Finding) {
	t.Helper()
	col := &core.Collector{}
	opts := core.DefaultOptions()
	opts.Timeout = 3 * time.Second
	rep, err := Audit(context.Background(), addr, opts, col)
	if err != nil {
		t.Fatal(err)
	}
	return rep, col.Findings()
}

func has(fs []core.Finding, id string) *core.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

var loop = []net.IP{net.ParseIP("127.0.0.1")}

func TestOZ010_ModernServerVersions(t *testing.T) {
	c := mkCert(t, certSpec{ips: loop, selfSigned: true})
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}})
	rep, fs := runAudit(t, addr)
	sup := map[string]bool{}
	for _, v := range rep.Versions {
		sup[v.Name] = v.Supported
	}
	if sup["TLS1.0"] || sup["TLS1.1"] || !sup["TLS1.2"] || !sup["TLS1.3"] {
		t.Fatalf("versions %+v", rep.Versions)
	}
	if has(fs, "tls-version-tls10") != nil {
		t.Fatal("unexpected tls1.0 finding")
	}
	if has(fs, "tls-cert-self-signed") == nil {
		t.Fatal("self-signed not reported")
	}
	if has(fs, "tls-ocsp-no-stapling") == nil {
		t.Fatal("ocsp info missing")
	}
	if rep.Cert == nil || rep.Cert.KeyType != "RSA" || rep.Cert.KeyBits != 2048 || rep.Cert.SigAlg == "" {
		t.Fatalf("cert %+v", rep.Cert)
	}
}

func TestOZ010_LegacyVersionsAndWeakCiphers(t *testing.T) {
	c := mkCert(t, certSpec{ips: loop})
	addr := serve(t, &tls.Config{
		Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
	rep, fs := runAudit(t, addr)
	if has(fs, "tls-version-tls10") == nil || has(fs, "tls-version-tls11") == nil {
		t.Fatalf("legacy versions not flagged: %+v", rep.Versions)
	}
	if f := has(fs, "tls-version-tls10"); f.Severity != core.Medium {
		t.Fatal("severity")
	}
	names := map[string]bool{}
	for _, c := range rep.Ciphers {
		names[c.Name] = true
	}
	if !names["TLS_RSA_WITH_AES_128_CBC_SHA"] || !names["TLS_RSA_WITH_3DES_EDE_CBC_SHA"] {
		t.Fatalf("ciphers %+v", rep.Ciphers)
	}
	if names["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"] {
		t.Fatal("strong suite reported")
	}
	if has(fs, "tls-cipher-insecure") == nil {
		t.Fatal("3DES is insecure in Go")
	}
	if rep.Grade != "F" {
		t.Fatalf("grade %s", rep.Grade)
	}
}

func TestOZ010_ExpiredAndExpiring(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name  string
		after time.Time
		id    string
		sev   core.Severity
	}{
		{"expired", now.Add(-24 * time.Hour), "tls-cert-expired", core.High},
		{"5days", now.Add(5 * 24 * time.Hour), "tls-cert-expiring-7d", core.High},
		{"20days", now.Add(20 * 24 * time.Hour), "tls-cert-expiring-30d", core.Medium},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mkCert(t, certSpec{ips: loop, notBefore: now.Add(-48 * time.Hour), notAfter: tc.after})
			addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}})
			_, fs := runAudit(t, addr)
			f := has(fs, tc.id)
			if f == nil || f.Severity != tc.sev {
				t.Fatalf("%s missing: %+v", tc.id, fs)
			}
		})
	}
}

func TestOZ010_HostnameMismatch(t *testing.T) {
	c := mkCert(t, certSpec{dns: []string{"other.example"}})
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}})
	_, fs := runAudit(t, addr)
	f := has(fs, "tls-cert-hostname-mismatch")
	if f == nil || f.Severity != core.High {
		t.Fatal("mismatch not reported")
	}
}

func TestOZ010_HostnameMatchWildcardInfo(t *testing.T) {
	c := mkCert(t, certSpec{dns: []string{"*.example.org"}, ips: loop})
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}})
	_, fs := runAudit(t, addr)
	if has(fs, "tls-cert-hostname-mismatch") != nil {
		t.Fatal("false mismatch")
	}
	if f := has(fs, "tls-cert-wildcard"); f == nil || f.Severity != core.Info {
		t.Fatal("wildcard info missing")
	}
}

func TestOZ010_WeakKeyAndSHA1(t *testing.T) {
	os.Setenv("GODEBUG", "rsa1024min=0")
	defer os.Unsetenv("GODEBUG")
	c := mkCert(t, certSpec{ips: loop, rsaBits: 1024})
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}, MaxVersion: tls.VersionTLS12})
	rep, fs := runAudit(t, addr)
	if rep.Cert == nil || rep.Cert.KeyBits != 1024 {
		t.Skip("1024-bit handshake unsupported by this Go runtime")
	}
	if f := has(fs, "tls-cert-weak-key"); f == nil || f.Severity != core.High {
		t.Fatal("weak key not reported")
	}
}

func TestOZ010_SHA1Signature(t *testing.T) {
	// Verify detection logic directly: SHA1-signed certs cannot be served by modern Go
	// clients/servers reliably, so craft the certificate and feed auditCert.
	c := mkCert(t, certSpec{ips: loop, sigAlg: x509.SHA1WithRSA})
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Skip(err)
	}
	rep := &Report{}
	var got []core.Finding
	auditCert(rep, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, "127.0.0.1", Config{}, time.Now(), func(f core.Finding) { got = append(got, f) })
	if f := has(got, "tls-cert-weak-signature"); f == nil || f.Severity != core.Medium {
		t.Fatalf("sha1 not flagged: %+v", got)
	}
}

func TestOZ010_ChainValidation(t *testing.T) {
	ca := mkCert(t, certSpec{})
	// CA-signed leaf with an untrusted (unknown) CA -> chain error but not self-signed.
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour * 24), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &ckey.PublicKey, ckey)
	caCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ckey}
	_ = ca
	leaf := mkCert(t, certSpec{ips: loop, ca: &caCert})
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{leaf}})
	rep, fs := runAudit(t, addr)
	if has(fs, "tls-cert-chain-invalid") == nil || rep.Cert.ChainError == "" {
		t.Fatalf("chain error missing: %+v", fs)
	}
	if has(fs, "tls-cert-self-signed") != nil {
		t.Fatal("not self-signed")
	}
	// trusting the CA clears it
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	col := &core.Collector{}
	opts := core.DefaultOptions()
	if _, err := AuditWith(context.Background(), addr, opts, col, Config{VerifyChain: true, Roots: pool}); err != nil {
		t.Fatal(err)
	}
	if has(col.Findings(), "tls-cert-chain-invalid") != nil {
		t.Fatal("chain should verify with custom root")
	}
	// flag off: no chain finding
	col2 := &core.Collector{}
	AuditWith(context.Background(), addr, opts, col2, Config{VerifyChain: false})
	if has(col2.Findings(), "tls-cert-chain-invalid") != nil {
		t.Fatal("chain check should be skipped")
	}
}

func TestOZ010_GradeRules(t *testing.T) {
	all := []VersionResult{{"TLS1.2", true}, {"TLS1.3", true}}
	if _, g := Grade(&Report{Versions: all}, nil); g != "A+" {
		t.Fatal(g)
	}
	if _, g := Grade(&Report{Versions: all}, []core.Finding{{Severity: core.Low}}); g != "A" {
		t.Fatal(g)
	}
	if _, g := Grade(&Report{Versions: all}, []core.Finding{{Severity: core.Medium}, {Severity: core.Medium}}); g != "B" {
		t.Fatal(g)
	}
	if _, g := Grade(&Report{Versions: all}, []core.Finding{{Severity: core.High}}); g != "F" {
		t.Fatal(g)
	}
	if _, g := Grade(&Report{Versions: all[:1]}, nil); g != "A" {
		t.Fatal(g)
	}
}

func TestOZ010_BadTargets(t *testing.T) {
	if _, err := Audit(context.Background(), "", core.DefaultOptions(), nil); err == nil {
		t.Fatal("empty target")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	opts := core.DefaultOptions()
	opts.Timeout = time.Second
	if _, err := Audit(context.Background(), addr, opts, nil); err == nil {
		t.Fatal("closed port should error")
	}
}

func TestOZ010_CommandScopeGuard(t *testing.T) {
	var out, errb bytes.Buffer
	oldO, oldE := cli.Stdout, cli.Stderr
	cli.Stdout, cli.Stderr = &out, &errb
	defer func() { cli.Stdout, cli.Stderr = oldO, oldE }()
	c := mkCert(t, certSpec{ips: loop})
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}})
	if code := run([]string{"-host", addr, "-silent"}); code != cli.ExitError {
		t.Fatalf("scope guard: %d", code)
	}
	o := t.TempDir() + "/r.json"
	code := run([]string{"-host", addr, "-authorized", "-silent", "-fail-on", "none", "-timeout", "3s", "-o", o})
	if code != cli.ExitClean {
		t.Fatalf("code %d %s", code, errb.String())
	}
	b, err := os.ReadFile(o)
	if err != nil || !strings.Contains(string(b), `"grade"`) || !strings.Contains(out.String(), "TLS1.3+") {
		t.Fatal("outputs")
	}
}
