// Package subdomain enumerates subdomains by wordlist DNS brute force and
// passive sources (crt.sh). Detection only. OZ-008
package subdomain

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

//go:embed wordlist.txt
var defaultWordlist string

// DefaultWordlist returns the embedded wordlist.
func DefaultWordlist() []string { return ParseWordlist(defaultWordlist) }

// ParseWordlist splits text into words (one per line; '#' comments, blanks and duplicates dropped).
func ParseWordlist(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// Resolver resolves host names. Implementations may additionally implement CNAMEResolver.
type Resolver interface {
	LookupHost(ctx context.Context, name string) ([]string, error)
}

// CNAMEResolver is an optional capability used for takeover fingerprinting.
type CNAMEResolver interface {
	LookupCNAME(ctx context.Context, name string) (string, error)
}

// NetResolver is a Resolver backed by net.Resolver.
type NetResolver struct{ R *net.Resolver }

// NewResolver returns a resolver using the system DNS, or the given server
// ("1.1.1.1" or "1.1.1.1:53") when server is not empty.
func NewResolver(server string, timeout time.Duration) *NetResolver {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	r := &net.Resolver{PreferGo: true}
	if server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
		}
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, server)
		}
	}
	return &NetResolver{R: r}
}

func (n *NetResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	return n.R.LookupHost(ctx, name)
}

func (n *NetResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return n.R.LookupCNAME(ctx, name)
}

// Source is a passive subdomain source.
type Source interface {
	Name() string
	Subdomains(ctx context.Context, domain string) ([]string, error)
}

// Config configures Enumerate.
type Config struct {
	Resolver    Resolver // required
	Wordlist    []string // nil => embedded default
	SkipBrute   bool     // do not brute force the wordlist
	Sources     []Source // passive sources (queried when non-empty)
	Concurrency int      // default 25
	RateLimit   int      // DNS lookups per second; 0 = unlimited
	Dangling    bool     // also check CNAMEs of names without address records (extra queries)
}

// Result is one discovered subdomain.
type Result struct {
	Name     string   `json:"name"`
	IPs      []string `json:"ips,omitempty"`
	CNAME    string   `json:"cname,omitempty"`
	Sources  []string `json:"sources"`
	Resolved bool     `json:"resolved"`
}

// Enumerate discovers subdomains of domain. Findings (Module "subdomain") go to sink (may be nil).
func Enumerate(ctx context.Context, domain string, cfg Config, sink core.Sink) ([]Result, error) {
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if domain == "" || strings.ContainsAny(domain, " /:") {
		return nil, fmt.Errorf("subdomain: invalid domain %q", domain)
	}
	if cfg.Resolver == nil {
		return nil, errors.New("subdomain: resolver is required")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 25
	}
	lim := netx.NewLimiter(cfg.RateLimit)
	e := &enum{cfg: cfg, domain: domain, lim: lim, found: map[string]*Result{}}

	e.wildcard(ctx)

	var firstErr error
	// passive names
	passive := map[string][]string{}
	for _, src := range cfg.Sources {
		names, err := src.Subdomains(ctx, domain)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", src.Name(), err)
			}
			continue
		}
		for _, n := range names {
			passive[n] = append(passive[n], src.Name())
		}
	}
	// brute names
	brute := map[string]bool{}
	if !cfg.SkipBrute {
		words := cfg.Wordlist
		if words == nil {
			words = DefaultWordlist()
		}
		for _, w := range words {
			w = strings.Trim(strings.ToLower(w), ".")
			if w != "" {
				brute[w+"."+domain] = true
			}
		}
	}
	type job struct {
		name    string
		sources []string
	}
	var jobs []job
	seen := map[string]bool{}
	for n, srcs := range passive {
		seen[n] = true
		if brute[n] {
			srcs = append(srcs, "brute")
		}
		jobs = append(jobs, job{n, srcs})
	}
	for n := range brute {
		if !seen[n] {
			jobs = append(jobs, job{n, []string{"brute"}})
		}
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].name < jobs[j].name })

	ch := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				if ctx.Err() != nil {
					continue
				}
				e.check(ctx, j.name, j.sources)
			}
		}()
	}
loop:
	for _, j := range jobs {
		select {
		case ch <- j:
		case <-ctx.Done():
			break loop
		}
	}
	close(ch)
	wg.Wait()

	out := make([]Result, 0, len(e.found))
	for _, r := range e.found {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if sink != nil {
		for _, r := range out {
			emit(sink, domain, r)
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if len(out) == 0 && firstErr != nil {
		return out, firstErr
	}
	return out, nil
}

type enum struct {
	cfg    Config
	domain string
	lim    *netx.Limiter
	mu     sync.Mutex
	found  map[string]*Result
	wild   map[string]bool // wildcard IPs
}

func randLabel() string {
	const al = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	for i := range b {
		b[i] = al[rand.Intn(len(al))]
	}
	return "vigil-" + string(b)
}

// wildcard resolves two random labels; if they resolve, their IPs are the wildcard set.
func (e *enum) wildcard(ctx context.Context) {
	e.wild = map[string]bool{}
	for i := 0; i < 2; i++ {
		if e.lim.Wait(ctx) != nil {
			return
		}
		ips, err := e.cfg.Resolver.LookupHost(ctx, randLabel()+"."+e.domain)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			e.wild[ip] = true
		}
	}
}

func (e *enum) isWildcardOnly(ips []string) bool {
	if len(e.wild) == 0 || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !e.wild[ip] {
			return false
		}
	}
	return true
}

func (e *enum) check(ctx context.Context, name string, sources []string) {
	passive := len(sources) > 1 || sources[0] != "brute"
	if e.lim.Wait(ctx) != nil {
		return
	}
	ips, err := e.cfg.Resolver.LookupHost(ctx, name)
	r := &Result{Name: name, Sources: sources}
	if err == nil && len(ips) > 0 {
		sort.Strings(ips)
		r.IPs, r.Resolved = ips, true
		if e.isWildcardOnly(ips) && !passive {
			return
		}
	} else if !passive && !e.cfg.Dangling {
		return
	}
	if cr, ok := e.cfg.Resolver.(CNAMEResolver); ok && (r.Resolved || passive || e.cfg.Dangling) {
		if e.lim.Wait(ctx) == nil {
			if c, err := cr.LookupCNAME(ctx, name); err == nil {
				c = strings.ToLower(strings.TrimSuffix(c, "."))
				if c != "" && c != name {
					r.CNAME = c
				}
			}
		}
	}
	if !r.Resolved && r.CNAME == "" && !passive {
		return
	}
	e.mu.Lock()
	e.found[name] = r
	e.mu.Unlock()
}

func emit(sink core.Sink, domain string, r Result) {
	now := time.Now()
	f := core.Finding{
		ID: "subdomain-found", Name: "Subdomain discovered", Module: "subdomain", Severity: core.Info,
		Target: domain, Matched: r.Name, Timestamp: now, Tags: []string{"subdomain", "recon"},
		Description: "Subdomain " + r.Name + " was discovered via " + strings.Join(r.Sources, ", ") + ".",
		Meta:        map[string]string{"sources": strings.Join(r.Sources, ","), "resolved": fmt.Sprint(r.Resolved)},
	}
	if len(r.IPs) > 0 {
		f.Extracted = map[string][]string{"ips": r.IPs}
		f.Evidence = r.Name + " -> " + strings.Join(r.IPs, ", ")
	}
	if r.CNAME != "" {
		f.Meta["cname"] = r.CNAME
	}
	sink.Emit(f)
	if svc, ok := TakeoverService(r.CNAME); ok {
		sink.Emit(core.Finding{
			ID: "subdomain-takeover-fingerprint", Name: "Possible subdomain takeover (fingerprint only)", Module: "subdomain",
			Severity: core.Info, Target: domain, Matched: r.Name, Timestamp: now,
			Description: r.Name + " points via CNAME to " + r.CNAME + " (" + svc + "). If the resource behind it is no longer claimed " +
				"the subdomain may be takeover-able. This is a fingerprint only; no verification request was made.",
			Remediation: "Verify the resource exists on " + svc + ". Remove the dangling CNAME record or re-claim the resource.",
			Evidence:    r.Name + " CNAME " + r.CNAME,
			Tags:        []string{"subdomain", "takeover", "dns"},
			Meta:        map[string]string{"cname": r.CNAME, "service": svc, "resolved": fmt.Sprint(r.Resolved)},
			References:  []string{"https://github.com/EdOverflow/can-i-take-over-xyz"},
		})
	}
}
