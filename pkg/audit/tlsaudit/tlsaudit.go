// Package tlsaudit audits a TLS endpoint: protocol versions, weak cipher
// suites and certificate health. Detection only. // OZ-010
package tlsaudit

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

// VersionResult is the outcome of one per-version handshake. // OZ-010
type VersionResult struct {
	Name      string `json:"name"`
	Supported bool   `json:"supported"`
}

// CipherResult is a weak/discouraged suite accepted by the server. // OZ-010
type CipherResult struct {
	Name     string   `json:"name"`
	ID       uint16   `json:"id"`
	Insecure bool     `json:"insecure"` // listed by tls.InsecureCipherSuites
	Reasons  []string `json:"reasons"`  // insecure, CBC, 3DES, RSA-kx
}

// CertSummary is the leaf certificate digest. // OZ-010
type CertSummary struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	SAN        []string  `json:"san"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	KeyType    string    `json:"keyType"`
	KeyBits    int       `json:"keyBits"`
	SigAlg     string    `json:"sigAlg"`
	SelfSigned bool      `json:"selfSigned"`
	Stapled    bool      `json:"ocspStapled"`
	ChainError string    `json:"chainError,omitempty"`
}

// Report is the result of Audit. // OZ-010
type Report struct {
	Target   string          `json:"target"`
	Versions []VersionResult `json:"versions"`
	Ciphers  []CipherResult  `json:"ciphers"`
	Cert     *CertSummary    `json:"cert,omitempty"`
	Score    int             `json:"score"`
	Grade    string          `json:"grade"`
}

// Config tunes Audit. // OZ-010
type Config struct {
	// VerifyChain verifies the chain against Roots (system pool when nil).
	VerifyChain bool
	Roots       *x509.CertPool
	// Now is injectable for tests.
	Now func() time.Time
}

var versions = []struct {
	name string
	id   uint16
}{
	{"TLS1.0", tls.VersionTLS10}, {"TLS1.1", tls.VersionTLS11},
	{"TLS1.2", tls.VersionTLS12}, {"TLS1.3", tls.VersionTLS13},
}

// Audit runs the audit with default config (chain verification on). // OZ-010
func Audit(ctx context.Context, hostport string, opts core.Options, sink core.Sink) (*Report, error) {
	return AuditWith(ctx, hostport, opts, sink, Config{VerifyChain: true})
}

// splitTarget returns dial address and host.
func splitTarget(hostport string) (addr, host string, err error) {
	hostport = strings.TrimSpace(hostport)
	hostport = strings.TrimPrefix(strings.TrimPrefix(hostport, "https://"), "tls://")
	if i := strings.IndexAny(hostport, "/?#"); i >= 0 {
		hostport = hostport[:i]
	}
	if hostport == "" {
		return "", "", errors.New("empty target")
	}
	if h, p, e := net.SplitHostPort(hostport); e == nil {
		return net.JoinHostPort(h, p), h, nil
	}
	h := strings.Trim(hostport, "[]")
	return net.JoinHostPort(h, "443"), h, nil
}

func dial(ctx context.Context, addr, host string, cfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := cfg.Clone()
	if net.ParseIP(host) == nil {
		c.ServerName = host
	}
	c.InsecureSkipVerify = true //nolint:gosec // audit tool: verification is done separately
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: c}
	conn, err := d.DialContext(cctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

// AuditWith is Audit with explicit Config. // OZ-010
func AuditWith(ctx context.Context, hostport string, opts core.Options, sink core.Sink, cfg Config) (*Report, error) {
	addr, host, err := splitTarget(hostport)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	rep := &Report{Target: addr}
	var all []core.Finding
	emit := func(f core.Finding) {
		f.Module, f.Target, f.Timestamp = "tls", addr, time.Now()
		if f.Matched == "" {
			f.Matched = addr
		}
		f.Tags = append([]string{"tls"}, f.Tags...)
		f.Evidence = core.TruncateEvidence(f.Evidence)
		all = append(all, f)
		if sink != nil {
			sink.Emit(f)
		}
	}

	// 1. per-version handshakes
	supported := map[uint16]bool{}
	var first error
	var leafConn *tls.ConnectionState
	for i := len(versions) - 1; i >= 0; i-- {
		v := versions[i]
		conn, e := dial(ctx, addr, host, &tls.Config{MinVersion: v.id, MaxVersion: v.id, CipherSuites: allSuites()}, opts.Timeout)
		if e == nil {
			supported[v.id] = true
			st := conn.ConnectionState()
			if leafConn == nil {
				leafConn = &st
			}
			conn.Close()
		} else if first == nil {
			first = e
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	for _, v := range versions {
		rep.Versions = append(rep.Versions, VersionResult{Name: v.name, Supported: supported[v.id]})
	}
	if leafConn == nil {
		return rep, fmt.Errorf("tls handshake failed with every protocol version: %w", first)
	}
	if supported[tls.VersionTLS10] {
		emit(core.Finding{ID: "tls-version-tls10", Name: "TLS 1.0 supported", Severity: core.Medium,
			Description: "The server accepts TLS 1.0, a deprecated protocol (RFC 8996).",
			Remediation: "Disable TLS 1.0 and require TLS 1.2 or newer.",
			Evidence:    "handshake with MinVersion=MaxVersion=TLS1.0 succeeded",
			References:  []string{"https://datatracker.ietf.org/doc/html/rfc8996"}})
	}
	if supported[tls.VersionTLS11] {
		emit(core.Finding{ID: "tls-version-tls11", Name: "TLS 1.1 supported", Severity: core.Medium,
			Description: "The server accepts TLS 1.1, a deprecated protocol (RFC 8996).",
			Remediation: "Disable TLS 1.1 and require TLS 1.2 or newer.",
			Evidence:    "handshake with MinVersion=MaxVersion=TLS1.1 succeeded",
			References:  []string{"https://datatracker.ietf.org/doc/html/rfc8996"}})
	}
	if !supported[tls.VersionTLS12] && !supported[tls.VersionTLS13] {
		emit(core.Finding{ID: "tls-no-modern-version", Name: "No TLS 1.2/1.3 support", Severity: core.High,
			Description: "Neither TLS 1.2 nor TLS 1.3 handshakes succeeded.",
			Remediation: "Enable TLS 1.2 and TLS 1.3."})
	}

	// 2. weak cipher suites (TLS <= 1.2 only; TLS 1.3 suites are not configurable)
	if supported[tls.VersionTLS10] || supported[tls.VersionTLS11] || supported[tls.VersionTLS12] {
		minV := uint16(tls.VersionTLS12)
		for _, v := range versions[:3] {
			if supported[v.id] {
				minV = v.id
				break
			}
		}
		var insecure, weak []string
		for _, cs := range weakCandidates() {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			conn, e := dial(ctx, addr, host, &tls.Config{MinVersion: minV, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{cs.ID}}, opts.Timeout)
			if e != nil {
				continue
			}
			neg := conn.ConnectionState().CipherSuite
			conn.Close()
			if neg != cs.ID {
				continue
			}
			rep.Ciphers = append(rep.Ciphers, cs)
			if cs.Insecure {
				insecure = append(insecure, cs.Name)
			} else {
				weak = append(weak, cs.Name)
			}
		}
		if len(insecure) > 0 {
			emit(core.Finding{ID: "tls-cipher-insecure", Name: "Insecure cipher suites accepted", Severity: core.High,
				Description: "The server accepts cipher suites that Go classifies as insecure (RC4, 3DES, CBC-SHA256, ...).",
				Remediation: "Restrict the server to AEAD suites with forward secrecy (ECDHE + AES-GCM / ChaCha20-Poly1305).",
				Evidence:    strings.Join(insecure, "\n"), Extracted: map[string][]string{"ciphers": insecure},
				References: []string{"https://ciphersuite.info/", "https://wiki.mozilla.org/Security/Server_Side_TLS"}})
		}
		if len(weak) > 0 {
			emit(core.Finding{ID: "tls-cipher-discouraged", Name: "Discouraged cipher suites accepted (CBC / RSA key exchange)", Severity: core.Low,
				Description: "The server accepts CBC-mode suites and/or static-RSA key exchange, which lack forward secrecy or are prone to padding-oracle attacks.",
				Remediation: "Prefer ECDHE with AES-GCM or ChaCha20-Poly1305 and remove static-RSA and CBC suites.",
				Evidence:    strings.Join(weak, "\n"), Extracted: map[string][]string{"ciphers": weak},
				References: []string{"https://wiki.mozilla.org/Security/Server_Side_TLS"}})
		}
	}

	// 3. certificate
	if len(leafConn.PeerCertificates) > 0 {
		auditCert(rep, leafConn, host, cfg, now(), emit)
	}

	rep.Score, rep.Grade = Grade(rep, all)
	return rep, nil
}

// weakCandidates lists suites to probe: Go's insecure suites plus secure-list
// suites that use CBC, 3DES or static RSA key exchange. // OZ-010
func weakCandidates() []CipherResult {
	var out []CipherResult
	for _, cs := range tls.InsecureCipherSuites() {
		if r := reasons(cs.Name, true); len(r) > 0 && usableBelow13(cs) {
			out = append(out, CipherResult{Name: cs.Name, ID: cs.ID, Insecure: true, Reasons: r})
		}
	}
	for _, cs := range tls.CipherSuites() {
		if r := reasons(cs.Name, false); len(r) > 0 && usableBelow13(cs) {
			out = append(out, CipherResult{Name: cs.Name, ID: cs.ID, Reasons: r})
		}
	}
	return out
}

func usableBelow13(cs *tls.CipherSuite) bool {
	for _, v := range cs.SupportedVersions {
		if v <= tls.VersionTLS12 {
			return true
		}
	}
	return false
}

func reasons(name string, insecure bool) []string {
	var r []string
	if insecure {
		r = append(r, "insecure")
	}
	if strings.Contains(name, "_CBC_") {
		r = append(r, "CBC")
	}
	if strings.Contains(name, "3DES") {
		r = append(r, "3DES")
	}
	if strings.HasPrefix(name, "TLS_RSA_") {
		r = append(r, "RSA-kx")
	}
	return r
}

func auditCert(rep *Report, st *tls.ConnectionState, host string, cfg Config, now time.Time, emit func(core.Finding)) {
	leaf := st.PeerCertificates[0]
	cs := &CertSummary{
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, SigAlg: leaf.SignatureAlgorithm.String(),
		Stapled: len(st.OCSPResponse) > 0,
	}
	cs.SAN = append(cs.SAN, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		cs.SAN = append(cs.SAN, ip.String())
	}
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		cs.KeyType, cs.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		cs.KeyType, cs.KeyBits = "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		cs.KeyType, cs.KeyBits = "Ed25519", 256
	default:
		cs.KeyType = leaf.PublicKeyAlgorithm.String()
	}
	cs.SelfSigned = leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil && leaf.Subject.String() == leaf.Issuer.String()
	rep.Cert = cs
	ev := fmt.Sprintf("subject=%s issuer=%s notAfter=%s", cs.Subject, cs.Issuer, cs.NotAfter.UTC().Format(time.RFC3339))

	// validity
	left := leaf.NotAfter.Sub(now)
	switch {
	case now.After(leaf.NotAfter):
		emit(core.Finding{ID: "tls-cert-expired", Name: "Certificate expired", Severity: core.High,
			Description: fmt.Sprintf("The certificate expired on %s.", leaf.NotAfter.UTC().Format("2006-01-02")),
			Remediation: "Renew and deploy a new certificate (automate with ACME).", Evidence: ev})
	case now.Before(leaf.NotBefore):
		emit(core.Finding{ID: "tls-cert-not-yet-valid", Name: "Certificate not yet valid", Severity: core.High,
			Description: "The certificate validity period has not started.", Remediation: "Check the server clock and the certificate dates.", Evidence: ev})
	case left < 7*24*time.Hour:
		emit(core.Finding{ID: "tls-cert-expiring-7d", Name: "Certificate expires in under 7 days", Severity: core.High,
			Description: fmt.Sprintf("The certificate expires in %.1f days.", left.Hours()/24),
			Remediation: "Renew the certificate immediately.", Evidence: ev})
	case left < 30*24*time.Hour:
		emit(core.Finding{ID: "tls-cert-expiring-30d", Name: "Certificate expires in under 30 days", Severity: core.Medium,
			Description: fmt.Sprintf("The certificate expires in %.0f days.", left.Hours()/24),
			Remediation: "Renew the certificate soon.", Evidence: ev})
	}
	if cs.SelfSigned {
		emit(core.Finding{ID: "tls-cert-self-signed", Name: "Self-signed certificate", Severity: core.Medium,
			Description: "The server presents a self-signed certificate that clients cannot trust.",
			Remediation: "Use a certificate issued by a trusted CA.", Evidence: ev})
	}

	// hostname (SAN; CN fallback is intentionally not honoured)
	var herr error
	if ip := net.ParseIP(host); ip != nil {
		herr = leaf.VerifyHostname(ip.String())
	} else {
		herr = leaf.VerifyHostname(host)
	}
	if herr != nil {
		emit(core.Finding{ID: "tls-cert-hostname-mismatch", Name: "Certificate does not match hostname", Severity: core.High,
			Description: fmt.Sprintf("Host %q is not covered by the certificate SAN list.", host),
			Remediation: "Issue a certificate whose SAN contains the served hostname.",
			Evidence:    "SAN=" + strings.Join(cs.SAN, ", ") + "\n" + herr.Error()})
	}

	// chain verification (separate flag)
	if cfg.VerifyChain {
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{Roots: cfg.Roots, Intermediates: inter, CurrentTime: now})
		if verr != nil {
			cs.ChainError = verr.Error()
			var ie x509.CertificateInvalidError
			expired := errors.As(verr, &ie) && ie.Reason == x509.Expired
			// self-signed / expired already reported with a dedicated finding
			if !cs.SelfSigned && !expired {
				emit(core.Finding{ID: "tls-cert-chain-invalid", Name: "Certificate chain validation failed", Severity: core.High,
					Description: "The chain does not validate against the trust store: " + verr.Error(),
					Remediation: "Serve the full chain (leaf plus intermediates) from a trusted CA.", Evidence: verr.Error()})
			}
		}
	}

	// key and signature strength
	if cs.KeyType == "RSA" && cs.KeyBits < 2048 {
		emit(core.Finding{ID: "tls-cert-weak-key", Name: "Weak RSA key", Severity: core.High,
			Description: fmt.Sprintf("RSA key is only %d bits.", cs.KeyBits),
			Remediation: "Use RSA 2048+ or ECDSA P-256.", Evidence: fmt.Sprintf("keyType=RSA bits=%d", cs.KeyBits)})
	}
	switch leaf.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.MD5WithRSA, x509.MD2WithRSA:
		emit(core.Finding{ID: "tls-cert-weak-signature", Name: "Weak certificate signature algorithm", Severity: core.Medium,
			Description: "The certificate is signed with " + cs.SigAlg + ".",
			Remediation: "Reissue the certificate using SHA-256 or stronger.", Evidence: "sigAlg=" + cs.SigAlg})
	}
	for _, n := range cs.SAN {
		if strings.HasPrefix(n, "*.") {
			emit(core.Finding{ID: "tls-cert-wildcard", Name: "Wildcard certificate in use", Severity: core.Info,
				Description: "A wildcard SAN entry covers every sub-domain; a key compromise has wide impact.",
				Evidence:    "SAN=" + n})
			break
		}
	}
	if cs.Stapled {
		emit(core.Finding{ID: "tls-ocsp-stapling", Name: "OCSP stapling enabled", Severity: core.Info,
			Description: "The server staples an OCSP response."})
	} else {
		emit(core.Finding{ID: "tls-ocsp-no-stapling", Name: "OCSP stapling not enabled", Severity: core.Info,
			Description: "The server did not staple an OCSP response.",
			Remediation: "Enable OCSP stapling to speed up and harden revocation checks."})
	}
}

// Grade computes the score and letter grade. // OZ-010
//
// Rules (documented, deterministic):
//
//	score starts at 100; deductions: finding High -30, Medium -10, Low -3 (Info 0);
//	no TLS 1.3 support -5.
//	F  : any High finding (expired/mismatch/weak key/insecure ciphers/...) or score < 50
//	D  : score < 65;  C: score < 80;  B: score < 90;  A: otherwise
//	A+ : score >= 98, TLS 1.3 supported and no Low-or-higher finding.
//	(HSTS is evaluated by the posture module and not part of this grade.)
func Grade(rep *Report, fs []core.Finding) (int, string) {
	score := 100
	high, low := false, false
	for _, f := range fs {
		switch f.Severity {
		case core.High, core.Critical:
			score -= 30
			high = true
			low = true
		case core.Medium:
			score -= 10
			low = true
		case core.Low:
			score -= 3
			low = true
		}
	}
	has13 := false
	for _, v := range rep.Versions {
		if v.Name == "TLS1.3" && v.Supported {
			has13 = true
		}
	}
	if !has13 {
		score -= 5
	}
	if score < 0 {
		score = 0
	}
	switch {
	case high || score < 50:
		return score, "F"
	case score < 65:
		return score, "D"
	case score < 80:
		return score, "C"
	case score < 90:
		return score, "B"
	case score >= 98 && has13 && !low:
		return score, "A+"
	default:
		return score, "A"
	}
}

// allSuites offers every suite Go implements so that version probes are not
// masked by Go's restricted default list (no RSA key exchange, no 3DES). // OZ-010
func allSuites() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}
