package templates

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

// Stats summarizes one Execute run.
type Stats struct {
	Templates    int           // templates executed (after intrusive filtering)
	Targets      int           // valid, in-scope targets
	Jobs         int           // target x template jobs run
	Requests     int64         // exchanges actually sent (http requests, dns queries, tcp connects, tls handshakes)
	CacheHits    int64         // exchanges answered from the response cache
	Matches      int64         // findings emitted
	Errors       int64         // request/target/template errors
	SkippedIntr  int           // templates skipped because they are intrusive
	Duration     time.Duration // wall time
	ErrorSamples []string      // first few error messages
}

// Engine runs templates against targets. Zero values are usable except Sink.
type Engine struct {
	Client *netx.Client // default: netx.NewClient(Opts)
	Opts   core.Options
	Sink   core.Sink

	Resolver Resolver                                                          // DNS (default NetResolver)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error) // tcp/ssl (default Client.Dial, rate limited)
	// Guard vets every URL/host that is not the original target (cross-host redirects,
	// absolute URLs inside templates). Without a Guard such requests are refused.
	Guard func(target string) error
	// IncludeIntrusive allows destructive/"intrusive" templates and non-safe HTTP methods.
	IncludeIntrusive bool
	MaxCacheBytes    int64

	cl        *netx.Client
	cache     *respCache
	requests  int64
	cacheHits int64
	matches   int64
	errs      int64
	mu        sync.Mutex
	samples   []string
}

const maxErrorSamples = 20

func (e *Engine) noteError(j *job, err error) {
	atomic.AddInt64(&e.errs, 1)
	e.mu.Lock()
	if len(e.samples) < maxErrorSamples {
		id, tg := "", ""
		if j != nil {
			id, tg = j.tpl.ID, j.tg.Raw
		}
		e.samples = append(e.samples, strings.TrimSpace(fmt.Sprintf("%s %s: %v", id, tg, err)))
	}
	e.mu.Unlock()
}

func (e *Engine) timeout() time.Duration {
	if e.Opts.Timeout > 0 {
		return e.Opts.Timeout
	}
	return 10 * time.Second
}

func (e *Engine) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if e.Dial != nil {
		return e.Dial(ctx, network, addr)
	}
	return e.cl.Dial(ctx, network, addr)
}

// job is one template run against one target.
type job struct {
	e    *Engine
	ctx  context.Context
	tpl  *Template
	tg   *target
	vars map[string]any // built-ins + template variables + internal extractor values
}

// Execute runs every template against every target and returns run statistics.
// The error is non-nil only when ctx was cancelled.
func (e *Engine) Execute(ctx context.Context, tpls []*Template, targets []string) (Stats, error) {
	start := time.Now()
	if e.Client == nil {
		e.Client = netx.NewClient(e.Opts)
	}
	// Private client copy that never auto-follows redirects: the engine follows them itself, safely.
	cl := *e.Client
	hc := *e.Client.HC
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cl.HC = &hc
	cl.FollowRedirects = false
	e.cl = &cl
	e.cache = newRespCache(e.MaxCacheBytes)
	atomic.StoreInt64(&e.requests, 0)
	atomic.StoreInt64(&e.cacheHits, 0)
	atomic.StoreInt64(&e.matches, 0)
	atomic.StoreInt64(&e.errs, 0)
	e.samples = nil
	if e.Resolver == nil {
		e.Resolver = &NetResolver{Limiter: e.Client.Limiter}
	}
	sink := e.Sink
	if sink == nil {
		sink = core.FuncSink(func(core.Finding) {})
	}
	e.Sink = sink

	var st Stats
	var run []*Template
	for _, t := range tpls {
		if t == nil {
			continue
		}
		if err := t.Compile(); err != nil {
			e.noteError(nil, err)
			continue
		}
		if t.Intrusive() && !e.IncludeIntrusive {
			st.SkippedIntr++
			continue
		}
		run = append(run, t)
	}
	var tgs []*target
	seen := map[string]bool{}
	for _, raw := range targets {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		tg, err := parseTarget(raw)
		if err != nil {
			e.noteError(nil, err)
			continue
		}
		if e.Guard != nil {
			if err := e.Guard(raw); err != nil {
				e.noteError(nil, err)
				continue
			}
		}
		tgs = append(tgs, tg)
	}
	st.Templates, st.Targets = len(run), len(tgs)

	workers := e.Opts.Concurrency
	if workers <= 0 {
		workers = 25
	}
	jobs := make(chan *job)
	var wg sync.WaitGroup
	var ran int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue
				}
				j.run()
				atomic.AddInt64(&ran, 1)
			}
		}()
	}
produce:
	for _, tg := range tgs {
		for _, t := range run {
			j := &job{e: e, ctx: ctx, tpl: t, tg: tg}
			select {
			case jobs <- j:
			case <-ctx.Done():
				break produce
			}
		}
	}
	close(jobs)
	wg.Wait()

	st.Jobs = int(atomic.LoadInt64(&ran))
	st.Requests = atomic.LoadInt64(&e.requests)
	st.CacheHits = atomic.LoadInt64(&e.cacheHits)
	st.Matches = atomic.LoadInt64(&e.matches)
	st.Errors = atomic.LoadInt64(&e.errs)
	e.mu.Lock()
	st.ErrorSamples = append([]string(nil), e.samples...)
	e.mu.Unlock()
	st.Duration = time.Since(start)
	return st, ctx.Err()
}

// run executes all protocol blocks of the template against the target.
func (j *job) run() {
	j.vars = j.tg.baseVars()
	keys := make([]string, 0, len(j.tpl.Variables))
	for k := range j.tpl.Variables {
		keys = append(keys, k)
	}
	for pass := 0; pass < 3; pass++ { // variables may reference one another
		for _, k := range keys {
			j.vars[k] = render(j.tpl.Variables[k], j.vars)
		}
	}
	httpOK := j.tg.HTTP == "http" || j.tg.HTTP == "https"
	if httpOK {
		for i := range j.tpl.HTTP {
			if j.runHTTP(&j.tpl.HTTP[i]) {
				return
			}
		}
	}
	for i := range j.tpl.DNS {
		if j.runDNS(&j.tpl.DNS[i]) {
			return
		}
	}
	for i := range j.tpl.Network {
		if j.runNetwork(&j.tpl.Network[i]) {
			return
		}
	}
	for i := range j.tpl.SSL {
		if j.runSSL(&j.tpl.SSL[i]) {
			return
		}
	}
}

// evalBlock runs extractors and matchers for one exchange and emits a finding on a match.
// matched reports the verdict, gateOnly that the block only gates later blocks.
func (j *job) evalBlock(ops *Operators, ec *evalCtx, protocol, matchedAt, reqText, respText string) (matched, gateOnly bool) {
	exts := ops.runExtractors(ec)
	visible := map[string][]string{}
	for _, x := range exts {
		if len(x.values) == 0 || x.name == "" {
			continue
		}
		ec.vars[x.name] = varValue(x.values)
		if x.internal {
			j.vars[x.name] = varValue(x.values)
		} else {
			visible[x.name] = append(visible[x.name], x.values...)
		}
	}
	res := ops.evaluate(ec)
	matched, gateOnly = res.matched, res.gateOnly
	if len(ops.Matchers) == 0 {
		matched = len(visible) > 0
	}
	if !matched || gateOnly {
		return matched, gateOnly
	}
	meta := map[string]string{"protocol": protocol}
	if len(res.names) > 0 {
		meta["matcher-name"] = strings.Join(dedupe(res.names), ",")
	}
	if ids := j.tpl.Info.Classification.CVEID; len(ids) > 0 {
		meta["cve-id"] = strings.Join(splitList(ids), ",")
	}
	if ids := j.tpl.Info.Classification.CWEID; len(ids) > 0 {
		meta["cwe-id"] = strings.Join(splitList(ids), ",")
	}
	if j.tpl.Path != "" {
		meta["template"] = j.tpl.Path
	}
	name := j.tpl.Info.Name
	if name == "" {
		name = j.tpl.ID
	}
	f := core.Finding{
		ID: j.tpl.ID, Name: name, Module: "template", Severity: j.tpl.Severity(),
		Target: j.tg.Raw, Matched: matchedAt,
		Description: strings.TrimSpace(j.tpl.Info.Description), Remediation: strings.TrimSpace(j.tpl.Info.Remediation),
		Evidence: buildEvidence(reqText, respText, res.snippets),
		Tags:     append([]string(nil), j.tpl.Info.Tags...), References: splitList(j.tpl.Info.Reference),
		Meta: meta, Timestamp: time.Now().UTC(),
	}
	if len(visible) > 0 {
		for k, v := range visible {
			visible[k] = dedupe(v)
		}
		f.Extracted = visible
	}
	atomic.AddInt64(&j.e.matches, 1)
	j.e.Sink.Emit(f)
	return true, false
}

const maxReqEvidence = 600

// buildEvidence joins the request dump and a response excerpt (windowed around the first
// matched snippet) into at most core.MaxEvidence bytes.
func buildEvidence(req, resp string, snippets []string) string {
	req = strings.ToValidUTF8(req, "")
	resp = strings.ToValidUTF8(resp, "")
	if len(req) > maxReqEvidence {
		req = req[:maxReqEvidence]
		req = strings.ToValidUTF8(req, "") + "…"
	}
	budget := core.MaxEvidence - len(req) - 40
	if budget < 256 {
		budget = 256
	}
	if len(resp) > budget {
		start := 0
		for _, s := range snippets {
			if s == "" {
				continue
			}
			if i := strings.Index(resp, s); i >= 0 {
				if i+len(s) > budget {
					start = i - budget/4
					if start < 0 {
						start = 0
					}
				}
				break
			}
		}
		end := start + budget
		if end > len(resp) {
			end = len(resp)
		}
		piece := strings.ToValidUTF8(resp[start:end], "")
		if start > 0 {
			piece = "…" + piece
		}
		resp = piece
	}
	var b strings.Builder
	if req != "" {
		b.WriteString(req)
		b.WriteString("\n\n--- response ---\n")
	}
	b.WriteString(resp)
	return core.TruncateEvidence(b.String())
}

func contextWithTimeout(j *job, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(j.ctx, d)
}
