// Package workflow runs the full Vigil pipeline against one target:
// scope guard -> probe -> (ports | tls | posture | templates) in parallel. OZ-016
package workflow

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/audit/tlsaudit"
	"github.com/atg06/vigil/pkg/audit/webposture"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
	"github.com/atg06/vigil/pkg/recon/ports"
	"github.com/atg06/vigil/pkg/recon/probe"
	"github.com/atg06/vigil/pkg/report"
	"github.com/atg06/vigil/pkg/templates"
	templatesfs "github.com/atg06/vigil/templates"
)

// Module names accepted by Config.Modules.
const (
	ModProbe     = "probe"
	ModPorts     = "ports"
	ModTLS       = "tls"
	ModPosture   = "posture"
	ModTemplates = "templates"
)

// AllModules is the default module order.
var AllModules = []string{ModProbe, ModPorts, ModTLS, ModPosture, ModTemplates}

// Config tunes a scan.
type Config struct {
	Modules          []string                   // default AllModules
	Ports            string                     // port spec, default "top100"
	TemplatePaths    []string                   // -t; empty = auto-detect, then embedded library
	IncludeIntrusive bool                       // run intrusive templates too (default false)
	Opts             core.Options               // concurrency, rate limit, timeout, lang
	Guard            func(string) error         // scope guard; nil refuses nothing (callers should set it)
	EmbeddedFS       fs.FS                      // fallback template library; default templatesfs.FS
	OnTemplates      func(n int, source string) // optional: called once the template library is loaded
}

// ModuleError records a module failure; the scan continues. OZ-016
type ModuleError struct {
	Module string
	Err    error
}

func (e ModuleError) Error() string { return e.Module + ": " + e.Err.Error() }

// Result is the outcome of Run.
type Result struct {
	Target   string
	BaseURL  string // live URL the web modules used
	Findings []core.Finding
	Meta     report.Meta
	Errors   []ModuleError
	Timings  map[string]time.Duration
	Modules  []string // modules that ran, in canonical order
}

// ParseModules normalizes a comma separated module list ("" = all).
func ParseModules(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return append([]string(nil), AllModules...), nil
	}
	alias := map[string]string{"template": ModTemplates, "tlsaudit": ModTLS, "web": ModPosture, "webposture": ModPosture, "port": ModPorts}
	want := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if a, ok := alias[p]; ok {
			p = a
		}
		ok := false
		for _, m := range AllModules {
			if m == p {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown module %q", p)
		}
		want[p] = true
	}
	var out []string
	for _, m := range AllModules {
		if want[m] {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), AllModules...), nil
	}
	return out, nil
}

type runState struct {
	mu      sync.Mutex
	errs    []ModuleError
	timings map[string]time.Duration
}

func (s *runState) fail(mod string, err error) {
	s.mu.Lock()
	s.errs = append(s.errs, ModuleError{mod, err})
	s.mu.Unlock()
}

func (s *runState) time(mod string, d time.Duration) {
	s.mu.Lock()
	s.timings[mod] += d
	s.mu.Unlock()
}

// Run executes the pipeline. The returned error is non-nil only for fatal
// problems (scope refusal, bad config, cancelled context before any work);
// module failures land in Result.Errors. Findings stream to sink (deduplicated).
func Run(ctx context.Context, target string, cfg Config, sink core.Sink) (*Result, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("workflow: empty target")
	}
	if cfg.Guard != nil {
		if err := cfg.Guard(target); err != nil {
			return nil, err
		}
	}
	mods := cfg.Modules
	if len(mods) == 0 {
		mods = AllModules
	}
	has := map[string]bool{}
	for _, m := range mods {
		has[m] = true
	}
	var ordered []string
	for _, m := range AllModules {
		if has[m] {
			ordered = append(ordered, m)
		}
	}
	opts := cfg.Opts
	if opts.Concurrency <= 0 {
		opts.Concurrency = core.DefaultOptions().Concurrency
	}
	if opts.Timeout <= 0 {
		opts.Timeout = core.DefaultOptions().Timeout
	}

	started := time.Now()
	col := &core.Collector{}
	var next core.Sink = col
	if sink != nil {
		next = core.MultiSink{col, sink}
	}
	dedup := core.NewDedupSink(next)
	st := &runState{timings: map[string]time.Duration{}}

	base := initialBase(target)

	// 1) probe: find the live URL
	if has[ModProbe] {
		t0 := time.Now()
		psink := core.FuncSink(func(f core.Finding) { dedup.Emit(f) })
		res, perrs := probe.ProbeAllGuarded(ctx, []string{target}, opts, psink, cfg.Guard)
		st.time(ModProbe, time.Since(t0))
		if len(res) > 0 {
			base = pickLive(res[0], cfg.Guard, base)
		} else {
			for _, e := range perrs {
				st.fail(ModProbe, e)
			}
			if len(perrs) == 0 {
				st.fail(ModProbe, errors.New("no response"))
			}
		}
	}
	bu, berr := url.Parse(base)
	if berr != nil || bu.Host == "" {
		return nil, fmt.Errorf("workflow: invalid target %q", target)
	}
	host := bu.Hostname()
	portNum := bu.Port()

	var wg sync.WaitGroup
	launch := func(mod string, fn func() error) {
		if !has[mod] {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			defer func() {
				if r := recover(); r != nil {
					st.fail(mod, fmt.Errorf("panic: %v", r))
				}
				st.time(mod, time.Since(t0))
			}()
			if err := fn(); err != nil && ctx.Err() == nil {
				st.fail(mod, err)
			}
		}()
	}

	launch(ModPorts, func() error {
		spec := cfg.Ports
		if spec == "" {
			spec = "top100"
		}
		pl, err := ports.ParsePorts(spec)
		if err != nil {
			return err
		}
		if p, e := strconv.Atoi(portNum); e == nil && p > 0 { // explicit port of the live URL is always checked
			dup := false
			for _, x := range pl {
				dup = dup || x == p
			}
			if !dup {
				pl = append(pl, p)
			}
		}
		_, err = ports.Scan(ctx, host, pl, opts, dedup)
		return err
	})
	launch(ModTLS, func() error {
		if bu.Scheme != "https" {
			return nil // nothing to audit on a plain-http target
		}
		hp := bu.Host
		if bu.Port() == "" {
			hp = net.JoinHostPort(host, "443")
		}
		_, err := tlsaudit.AuditWith(ctx, hp, opts, dedup, tlsaudit.Config{VerifyChain: true})
		return err
	})
	launch(ModPosture, func() error {
		pc := netx.NewClient(opts)
		pc.Guard = cfg.Guard
		_, err := webposture.Audit(ctx, base, pc, dedup)
		return err
	})
	launch(ModTemplates, func() error {
		flt := templates.Filter{IncludeIntrusive: cfg.IncludeIntrusive}
		if net.ParseIP(host) != nil {
			flt.ExcludeTags = []string{"dns"} // DNS record checks are meaningless for an IP literal
		}
		lr, src := LoadTemplates(cfg.TemplatePaths, flt, cfg.EmbeddedFS)
		if cfg.OnTemplates != nil {
			cfg.OnTemplates(len(lr.Templates), src)
		}
		for _, e := range lr.Errors {
			st.fail(ModTemplates, e)
		}
		if len(lr.Templates) == 0 {
			return errors.New("no templates loaded from " + src)
		}
		tc := netx.NewClient(opts)
		tc.Guard = cfg.Guard
		eng := &templates.Engine{Client: tc, Opts: opts, Sink: dedup, Guard: cfg.Guard}
		_, err := eng.Execute(ctx, lr.Templates, []string{base})
		return err
	})
	wg.Wait()

	findings := col.Findings()
	// per-module counts from the final, deduplicated findings
	stats := map[string]int{}
	for _, m := range ordered {
		stats[m] = 0
	}
	for _, f := range findings {
		stats[moduleKey(f.Module)]++
	}
	for m, d := range st.timings {
		stats[m+"_ms"] = int(d.Milliseconds())
	}
	stats["errors"] = len(st.errs)
	score, grade := report.Grade(findings)
	meta := report.Meta{
		Target: target, Started: started, Finished: time.Now(), Modules: ordered,
		Score: score, Grade: grade, Stats: stats, Lang: opts.Lang,
	}
	res := &Result{Target: target, BaseURL: base, Findings: findings, Meta: meta, Errors: st.errs, Timings: st.timings, Modules: ordered}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// moduleKey maps a finding's module name to the scan module that produced it.
func moduleKey(m string) string {
	if m == "template" {
		return ModTemplates
	}
	return m
}

// initialBase derives the first guess of the live URL from the target.
func initialBase(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	return "https://" + target
}

// pickLive chooses the URL later modules use: the final URL after redirects
// when the guard allows its host, else the first URL that answered.
func pickLive(r *probe.Result, guard func(string) error, fallback string) string {
	for _, c := range []string{r.FinalURL, r.URL} {
		if c == "" {
			continue
		}
		if guard != nil && guard(c) != nil {
			continue
		}
		return c
	}
	return fallback
}

// LoadTemplates finds the template library. Search order: explicit paths;
// $VIGIL_TEMPLATES; ./templates next to the binary; ./templates in the working
// directory; finally the library embedded in the binary. It returns the load
// result and a human readable source.
func LoadTemplates(paths []string, f templates.Filter, embedded fs.FS) (*templates.LoadResult, string) {
	if len(paths) > 0 {
		return templates.Load(paths, f), strings.Join(paths, ",")
	}
	var cands []string
	if v := strings.TrimSpace(os.Getenv("VIGIL_TEMPLATES")); v != "" {
		cands = append(cands, v)
	}
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Join(filepath.Dir(exe), "templates"))
	}
	cands = append(cands, "templates")
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			if r := templates.Load([]string{c}, f); len(r.Templates) > 0 {
				return r, c
			}
		}
	}
	if embedded == nil {
		embedded = templatesfs.FS
	}
	return templates.LoadFS(embedded, f), "embedded"
}
