package templates

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// OZ-005: ssl protocol.

var tlsVersions = map[string]uint16{"tls10": tls.VersionTLS10, "tls11": tls.VersionTLS11, "tls12": tls.VersionTLS12, "tls13": tls.VersionTLS13}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "tls10"
	case tls.VersionTLS11:
		return "tls11"
	case tls.VersionTLS12:
		return "tls12"
	case tls.VersionTLS13:
		return "tls13"
	}
	return fmt.Sprintf("0x%04x", v)
}

type sslResult struct {
	vars map[string]any
	raw  string
}

func (j *job) runSSL(r *SSLRequest) (abort bool) {
	sv := copyVars(j.vars)
	if !j.tg.Explicit { // an http(s):// scheme default (80) is not a TLS port
		sv["Port"] = "443"
		sv["Hostname"] = j.tg.Host + ":443"
	}
	addr := strings.TrimSpace(render(firstNonEmpty(r.Address, "{{Host}}:{{Port}}"), sv))
	host, port := splitHostPort(addr)
	if host == "" {
		j.e.noteError(j, fmt.Errorf("ssl: invalid address %q", addr))
		return false
	}
	if port == "" {
		port = "443"
	}
	addr = net.JoinHostPort(host, port)
	if !sameHostName(host, j.tg.Host) {
		if j.e.Guard == nil {
			j.e.noteError(j, fmt.Errorf("ssl address %q differs from the target and no scope guard is configured", host))
			return false
		}
		if err := j.e.Guard(host); err != nil {
			j.e.noteError(j, err)
			return false
		}
	}
	minV, maxV := tlsVersions[strings.ToLower(r.MinVersion)], tlsVersions[strings.ToLower(r.MaxVersion)]
	if r.MinVersion != "" && minV == 0 || r.MaxVersion != "" && maxV == 0 {
		j.e.noteError(j, fmt.Errorf("ssl: invalid min_version/max_version"))
		return false
	}
	pinned := r.MinVersion != "" || r.MaxVersion != ""
	v, err, hit := j.e.cache.do(fmt.Sprintf("ssl\x00%s\x00%d\x00%d", addr, minV, maxV), func() (any, int64, error) {
		atomic.AddInt64(&j.e.requests, 1)
		res, err := j.handshake(addr, host, port, minV, maxV)
		if err != nil {
			return nil, 0, err
		}
		return res, int64(len(res.raw)) + 512, nil
	})
	if hit {
		atomic.AddInt64(&j.e.cacheHits, 1)
	}
	if err != nil {
		// a refused handshake with a pinned version range is an expected "not supported" outcome
		if j.ctx.Err() == nil && !(pinned && isHandshakeErr(err)) {
			j.e.noteError(j, err)
		}
		return false
	}
	res := v.(*sslResult)
	vars := copyVars(j.vars)
	for k, x := range res.vars {
		vars[k] = x
	}
	ec := &evalCtx{
		parts:       map[string]string{"raw": res.raw, "all": res.raw, "response": res.raw, "body": res.raw},
		defaultPart: "raw", vars: vars, kvals: map[string][]string{},
	}
	matched, gateOnly := j.evalBlock(&r.Operators, ec, "ssl", addr, "TLS handshake "+addr, res.raw)
	return gateOnly && !matched
}

func isHandshakeErr(err error) bool {
	s := err.Error()
	return strings.Contains(s, "tls:") || strings.Contains(s, "handshake") || strings.Contains(s, "protocol version")
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (j *job) handshake(addr, host, port string, minV, maxV uint16) (*sslResult, error) {
	ctx, cancel := contextWithTimeout(j, j.e.timeout())
	defer cancel()
	raw, err := j.e.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if minV == 0 {
		minV = tls.VersionTLS10
	}
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: minV, MaxVersion: maxV} //nolint:gosec // assessment tool: inspects broken certs on purpose
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	vars := map[string]any{
		"tls_version": tlsVersionName(st.Version), "cipher": tls.CipherSuiteName(st.CipherSuite),
		"host": host, "port": port, "negotiated_protocol": st.NegotiatedProtocol,
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tls_version: %s\ncipher: %s\n", vars["tls_version"], vars["cipher"])
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		now := time.Now()
		sans := append(append([]string(nil), c.DNSNames...), ipStrings(c.IPAddresses)...)
		selfSigned := bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
		inter := x509.NewCertPool()
		for _, ic := range st.PeerCertificates[1:] {
			inter.AddCert(ic)
		}
		_, verr := c.Verify(x509.VerifyOptions{Intermediates: inter, DNSName: "", CurrentTime: now})
		fp := sha256.Sum256(c.Raw)
		vars["subject_cn"], vars["subject_dn"], vars["subject_an"] = c.Subject.CommonName, c.Subject.String(), sans
		vars["issuer_cn"], vars["issuer_dn"] = c.Issuer.CommonName, c.Issuer.String()
		vars["issuer_org"] = strings.Join(c.Issuer.Organization, ",")
		vars["not_before"], vars["not_after"] = float64(c.NotBefore.Unix()), float64(c.NotAfter.Unix())
		vars["expired"] = now.After(c.NotAfter) || now.Before(c.NotBefore)
		vars["days_until_expiry"] = float64(int(c.NotAfter.Sub(now).Hours() / 24))
		vars["self_signed"] = selfSigned
		vars["mismatched"] = c.VerifyHostname(host) != nil
		vars["untrusted"] = verr != nil
		vars["serial"] = c.SerialNumber.Text(16)
		vars["fingerprint_sha256"] = hex.EncodeToString(fp[:])
		vars["signature_algorithm"] = c.SignatureAlgorithm.String()
		vars["wildcard_certificate"] = strings.HasPrefix(c.Subject.CommonName, "*.")
		fmt.Fprintf(&b, "subject_cn: %s\nsubject_an: %s\nissuer_dn: %s\nnot_after: %s\nexpired: %v\nself_signed: %v\nmismatched: %v\nuntrusted: %v\nsignature_algorithm: %s\nfingerprint_sha256: %s\n",
			c.Subject.CommonName, strings.Join(sans, ","), c.Issuer.String(), c.NotAfter.UTC().Format(time.RFC3339),
			vars["expired"], selfSigned, vars["mismatched"], vars["untrusted"], c.SignatureAlgorithm, vars["fingerprint_sha256"])
	}
	_ = conn.Close()
	return &sslResult{vars: vars, raw: b.String()}, nil
}

func ipStrings(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}
