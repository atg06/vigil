package probe

// OZ-009: HTTP probe.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

// Hop is one step of a redirect chain.
type Hop struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
}

// Result is the outcome of probing one target.
type Result struct {
	Input         string        `json:"input"`
	URL           string        `json:"url"`       // first URL that answered
	FinalURL      string        `json:"final_url"` // after redirects
	Scheme        string        `json:"scheme"`
	Status        int           `json:"status"`
	Title         string        `json:"title,omitempty"`
	Server        string        `json:"server,omitempty"`
	ContentType   string        `json:"content_type,omitempty"`
	ContentLength int64         `json:"content_length"`
	Redirects     []Hop         `json:"redirects,omitempty"`
	Hash          string        `json:"hash"` // short sha256 of the body
	Tech          []Tech        `json:"tech,omitempty"`
	Duration      time.Duration `json:"duration"`

	raw string
}

const maxHops = 10

// NormalizeTargets returns the URLs to try for a target: URLs with a scheme
// are used as is; bare hosts try https first, then http.
func NormalizeTargets(target string) ([]string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return nil, errors.New("probe: empty target")
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("probe: invalid target %q", target)
		}
		return []string{u.String()}, nil
	}
	if strings.ContainsAny(t, " \t\r\n") {
		return nil, fmt.Errorf("probe: invalid target %q", target)
	}
	for _, s := range []string{"https://", "http://"} {
		if u, err := url.Parse(s + t); err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("probe: invalid target %q", target)
		}
	}
	return []string{"https://" + t, "http://" + t}, nil
}

// Probe requests target and returns the collected information. For targets
// without a scheme it tries https, then http. Redirects are followed manually
// (up to 10 hops) so the chain can be reported.
func Probe(ctx context.Context, target string, client *netx.Client) (*Result, error) {
	if client == nil {
		client = netx.NewClient(core.DefaultOptions())
	}
	urls, err := NormalizeTargets(target)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, u := range urls {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		r, err := probeURL(ctx, u, client)
		if err == nil {
			r.Input = target
			return r, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func probeURL(ctx context.Context, start string, client *netx.Client) (*Result, error) {
	begin := time.Now()
	cur := start
	var chain []Hop
	var resp *netx.Response
	for i := 0; ; i++ {
		r, err := client.Get(ctx, cur)
		if err != nil {
			return nil, err
		}
		resp = r
		final := r.URL
		if final == "" {
			final = cur
		}
		loc := r.Header.Get("Location")
		if r.StatusCode >= 300 && r.StatusCode < 400 && loc != "" && i < maxHops {
			chain = append(chain, Hop{URL: cur, Status: r.StatusCode, Location: loc})
			base, perr := url.Parse(cur)
			next, nerr := url.Parse(loc)
			if perr != nil || nerr != nil {
				break
			}
			nu := base.ResolveReference(next).String()
			// OZ-002: never follow a redirect to a host the scope lock does not allow;
			// the 3xx response itself is reported as the final answer.
			if client.Guard != nil && client.Guard(nu) != nil {
				break
			}
			cur = nu
			continue
		}
		if final != cur { // client followed redirects itself
			chain = append(chain, Hop{URL: cur, Status: 0, Location: final})
			cur = final
		}
		break
	}
	sum := sha256.Sum256(resp.Body)
	res := &Result{
		URL: start, FinalURL: cur, Status: resp.StatusCode,
		Title:         extractTitle(resp.Body),
		Server:        resp.Header.Get("Server"),
		ContentType:   resp.Header.Get("Content-Type"),
		ContentLength: resp.ContentLength,
		Redirects:     chain,
		Hash:          hex.EncodeToString(sum[:])[:16],
		Tech:          DetectTech(resp),
		Duration:      time.Since(begin),
		raw:           resp.Raw,
	}
	if res.ContentLength < 0 {
		res.ContentLength = int64(len(resp.Body))
	}
	if u, err := url.Parse(cur); err == nil {
		res.Scheme = u.Scheme
	}
	return res, nil
}

// TechNames returns "Name version" strings of detected technologies.
func (r *Result) TechNames() []string {
	out := make([]string, 0, len(r.Tech))
	for _, t := range r.Tech {
		out = append(out, t.String())
	}
	return out
}

// Finding converts the result into an Info finding (Module "probe").
func (r *Result) Finding() core.Finding {
	desc := fmt.Sprintf("HTTP %d from %s", r.Status, r.FinalURL)
	if r.Title != "" {
		desc += fmt.Sprintf(" (title: %q)", r.Title)
	}
	f := core.Finding{
		ID: "http-probe", Name: "HTTP service detected", Module: "probe", Severity: core.Info,
		Target: r.Input, Matched: r.FinalURL, Description: desc + ".", Timestamp: time.Now(),
		Tags:      []string{"probe", "http", "tech"},
		Extracted: map[string][]string{},
		Meta: map[string]string{
			"status": strconv.Itoa(r.Status), "hash": r.Hash, "scheme": r.Scheme, "redirects": strconv.Itoa(len(r.Redirects)),
		},
	}
	if r.Title != "" {
		f.Extracted["title"] = []string{r.Title}
	}
	if r.Server != "" {
		f.Extracted["server"] = []string{r.Server}
	}
	if r.ContentType != "" {
		f.Meta["content_type"] = r.ContentType
	}
	if techs := r.TechNames(); len(techs) > 0 {
		f.Extracted["technologies"] = techs
	}
	if len(f.Extracted) == 0 {
		f.Extracted = nil
	}
	ev := r.raw
	if i := strings.Index(ev, "\r\n\r\n"); i >= 0 {
		ev = ev[:i]
	}
	f.Evidence = core.TruncateEvidence(ev)
	return f
}

// ProbeAll probes targets concurrently, emitting one Info finding per live
// target to sink (may be nil). Results are returned in input order; targets
// that fail are skipped and reported in the returned error map.
func ProbeAll(ctx context.Context, targets []string, opts core.Options, sink core.Sink) ([]*Result, map[string]error) {
	return ProbeAllGuarded(ctx, targets, opts, sink, nil)
}

// ProbeAllGuarded is ProbeAll with a scope guard that vets every request and
// every redirect hop (OZ-002).
func ProbeAllGuarded(ctx context.Context, targets []string, opts core.Options, sink core.Sink, guard func(string) error) ([]*Result, map[string]error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 25
	}
	client := netx.NewClient(opts)
	client.Guard = guard
	results := make([]*Result, len(targets))
	errs := map[string]error{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, opts.Concurrency)
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r, err := Probe(ctx, t, client)
			if err != nil {
				mu.Lock()
				errs[t] = err
				mu.Unlock()
				return
			}
			results[i] = r
			if sink != nil {
				sink.Emit(r.Finding())
			}
		}()
	}
	wg.Wait()
	out := results[:0]
	for _, r := range results {
		if r != nil {
			out = append(out, r)
		}
	}
	return out, errs
}
