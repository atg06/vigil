package templates

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/atg06/vigil/pkg/netx"
)

// OZ-005: DNS protocol.

// DNSTypes are the supported record types.
var DNSTypes = []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS"}

// DNSRecord is one answer record.
type DNSRecord struct {
	Name  string
	Type  string
	Value string // A/AAAA: IP, CNAME/NS: target, MX: "pref host", TXT: text
}

// DNSResult is a resolver reply. Rcode is "NOERROR" or "NXDOMAIN" (name/data not found).
type DNSResult struct {
	Rcode   string
	Records []DNSRecord
}

// Resolver is the injectable DNS lookup interface.
type Resolver interface {
	Lookup(ctx context.Context, name, qtype string) (*DNSResult, error)
}

// NetResolver resolves with the Go resolver, optionally against a fixed Server ("ip" or "ip:port").
type NetResolver struct {
	Server  string
	Limiter *netx.Limiter
}

func (r *NetResolver) resolver() *net.Resolver {
	if r.Server == "" {
		return net.DefaultResolver
	}
	srv := r.Server
	if _, _, err := net.SplitHostPort(srv); err != nil {
		srv = net.JoinHostPort(srv, "53")
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv)
	}}
}

// Lookup implements Resolver.
func (r *NetResolver) Lookup(ctx context.Context, name, qtype string) (*DNSResult, error) {
	if err := r.Limiter.Wait(ctx); err != nil {
		return nil, err
	}
	res := r.resolver()
	fq := strings.TrimSuffix(name, ".") + "."
	out := &DNSResult{Rcode: "NOERROR"}
	var err error
	switch qtype {
	case "A", "AAAA":
		var ips []net.IP
		ips, err = res.LookupIP(ctx, map[string]string{"A": "ip4", "AAAA": "ip6"}[qtype], name)
		for _, ip := range ips {
			out.Records = append(out.Records, DNSRecord{Name: fq, Type: qtype, Value: ip.String()})
		}
	case "CNAME":
		var c string
		c, err = res.LookupCNAME(ctx, name)
		if err == nil && c != "" && !strings.EqualFold(c, fq) {
			out.Records = append(out.Records, DNSRecord{Name: fq, Type: "CNAME", Value: c})
		}
	case "TXT":
		var txt []string
		txt, err = res.LookupTXT(ctx, name)
		for _, t := range txt {
			out.Records = append(out.Records, DNSRecord{Name: fq, Type: "TXT", Value: t})
		}
	case "MX":
		var mx []*net.MX
		mx, err = res.LookupMX(ctx, name)
		for _, m := range mx {
			out.Records = append(out.Records, DNSRecord{Name: fq, Type: "MX", Value: fmt.Sprintf("%d %s", m.Pref, m.Host)})
		}
	case "NS":
		var ns []*net.NS
		ns, err = res.LookupNS(ctx, name)
		for _, n := range ns {
			out.Records = append(out.Records, DNSRecord{Name: fq, Type: "NS", Value: n.Host})
		}
	default:
		return nil, fmt.Errorf("unsupported dns type %q", qtype)
	}
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return &DNSResult{Rcode: "NXDOMAIN"}, nil
		}
		return nil, err
	}
	return out, nil
}

func (r DNSResult) answerText() string {
	recs := append([]DNSRecord(nil), r.Records...)
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Value < recs[j].Value })
	var b strings.Builder
	for _, x := range recs {
		v := x.Value
		if x.Type == "TXT" {
			v = `"` + v + `"`
		}
		fmt.Fprintf(&b, "%s\tIN\t%s\t%s\n", x.Name, x.Type, v)
	}
	return b.String()
}

func (j *job) runDNS(r *DNSRequest) (abort bool) {
	if r.Type == DNSTypeCAA { // OZ-005: stdlib cannot resolve CAA; skip silently (lint warns)
		return false
	}
	name := strings.TrimSpace(render(r.Name, j.vars))
	if name == "" || strings.Contains(name, "{{") {
		j.e.noteError(j, fmt.Errorf("dns: cannot resolve name %q", r.Name))
		return false
	}
	if !sameHostName(name, j.tg.Host) && j.e.Guard != nil {
		if err := j.e.Guard(name); err != nil {
			j.e.noteError(j, err)
			return false
		}
	} else if !sameHostName(name, j.tg.Host) {
		j.e.noteError(j, fmt.Errorf("dns name %q differs from the target and no scope guard is configured", name))
		return false
	}
	v, err, hit := j.e.cache.do("dns\x00"+r.Type+"\x00"+strings.ToLower(name), func() (any, int64, error) {
		atomic.AddInt64(&j.e.requests, 1)
		ctx, cancel := context.WithTimeout(j.ctx, j.e.timeout())
		defer cancel()
		res, err := j.e.Resolver.Lookup(ctx, name, r.Type)
		if err != nil {
			return nil, 0, err
		}
		return res, int64(256 + 64*len(res.Records)), nil
	})
	if hit {
		atomic.AddInt64(&j.e.cacheHits, 1)
	}
	if err != nil {
		if j.ctx.Err() == nil {
			j.e.noteError(j, err)
		}
		return false
	}
	res := v.(*DNSResult)
	answer := res.answerText()
	question := fmt.Sprintf(";; QUESTION: %s. IN %s\n", strings.TrimSuffix(name, "."), r.Type)
	raw := fmt.Sprintf(";; status: %s\n%s;; ANSWER:\n%s", res.Rcode, question, answer)
	vars := copyVars(j.vars)
	vars["answer"], vars["raw"], vars["rcode"], vars["host"], vars["name"], vars["type"] = answer, raw, res.Rcode, j.tg.Host, name, r.Type
	vars["records"] = float64(len(res.Records))
	ec := &evalCtx{
		parts:       map[string]string{"answer": answer, "raw": raw, "all": raw, "response": raw, "body": raw, "rcode": res.Rcode, "status": res.Rcode, "question": question},
		defaultPart: "raw", vars: vars, kvals: map[string][]string{},
	}
	for _, rec := range res.Records {
		k := strings.ToLower(rec.Type)
		ec.kvals[k] = append(ec.kvals[k], rec.Value)
	}
	matched, gateOnly := j.evalBlock(&r.Operators, ec, "dns", name, question, raw)
	return gateOnly && !matched
}

func sameHostName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}
