package workflow

// OZ-016: `vigil scan` command.

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/report"
	"github.com/atg06/vigil/pkg/scope"
)

func init() {
	cli.Register(cli.Command{Name: "scan", Summary: "scan.summary", Run: runScan})
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*m = append(*m, p)
		}
	}
	return nil
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	cm := cli.CommonFlags(fs)
	u := fs.String("u", "", i18n.T("scan.flag.u"))
	l := fs.String("l", "", i18n.T("scan.flag.l"))
	mods := fs.String("modules", "", i18n.T("scan.flag.modules"))
	pspec := fs.String("ports", "top100", i18n.T("scan.flag.ports"))
	var tpaths multiFlag
	fs.Var(&tpaths, "t", i18n.T("scan.flag.t"))
	intrusive := fs.Bool("include-intrusive", false, i18n.T("scan.flag.intrusive"))
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return cli.ExitClean
		}
		return cli.ExitError
	}
	opts := cm.Options()
	fail := func(err error) int {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	if err := cm.ValidateFormat(); err != nil {
		return fail(err)
	}
	if _, _, err := cm.FailSeverity(); err != nil {
		return fail(err)
	}
	var targets []string
	var tl multiFlag
	_ = tl.Set(*u)
	targets = append(targets, tl...)
	if *l != "" {
		f, err := os.Open(*l)
		if err != nil {
			return fail(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if t := strings.TrimSpace(sc.Text()); t != "" && !strings.HasPrefix(t, "#") {
				targets = append(targets, t)
			}
		}
		f.Close()
	}
	if len(targets) == 0 {
		return fail(fmt.Errorf("%s", i18n.T("scan.missing")))
	}
	modules, err := ParseModules(*mods)
	if err != nil {
		return fail(fmt.Errorf("%s", i18n.T("scan.bad_module", strings.TrimSpace(*mods))))
	}
	guard, err := cm.Guard()
	if err != nil {
		return fail(err)
	}
	// every target is vetted before anything is sent
	for _, t := range targets {
		if err := guard.Check(t); err != nil {
			return fail(err)
		}
		if scope.IsPrivate(t) {
			fmt.Fprintln(cli.Stderr, i18n.T("scope.private_warn", t))
		}
	}

	cli.Banner(cli.Stderr, cm.Silent)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	live := !cm.Silent && !cm.ToStdout()
	var mu sync.Mutex
	color := report.ColorEnabled(cli.Stdout)
	sink := core.FuncSink(func(f core.Finding) {
		if !live {
			return
		}
		mu.Lock()
		report.PrintLive(cli.Stdout, f, color)
		mu.Unlock()
	})

	cfg := Config{
		Modules: modules, Ports: *pspec, TemplatePaths: tpaths, IncludeIntrusive: *intrusive,
		Opts: opts, Guard: guard.Check,
		OnTemplates: func(n int, src string) {
			if !cm.Silent {
				fmt.Fprintln(cli.Stderr, i18n.T("scan.templates_source", n, src))
			}
		},
	}

	started := time.Now()
	var all []core.Finding
	var results []*Result
	var runErr error
	for _, t := range targets {
		res, err := Run(ctx, t, cfg, sink)
		if res != nil {
			results = append(results, res)
			all = append(all, res.Findings...)
		}
		if err != nil {
			runErr = err
			break
		}
	}
	if len(results) == 0 {
		if runErr != nil {
			return fail(runErr)
		}
		return cli.ExitError
	}
	meta := mergeMeta(results, targets, started, all)
	for _, r := range results {
		for _, e := range r.Errors {
			if !cm.Silent {
				fmt.Fprintln(cli.Stderr, i18n.T("scan.module_error", e.Module, e.Err))
			}
		}
	}

	if cm.ToStdout() || cm.Output != "" {
		if _, err := cm.WriteReport(all, meta, nil); err != nil {
			return fail(err)
		}
		if cm.Output != "" && !cm.Silent {
			fmt.Fprintln(cli.Stderr, i18n.T("recon.written", cm.Output))
		}
	} else if !cm.Silent {
		PrintSummary(cli.Stdout, meta, results, color)
	}

	if runErr != nil {
		return cli.ExitError
	}
	failed := 0
	total := 0
	for _, r := range results {
		failed += countFailedModules(r)
		total += len(r.Modules)
	}
	if total > 0 && failed >= total {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", i18n.T("scan.all_failed")))
		return cli.ExitError
	}
	return cm.ExitCodeFor(all)
}

func countFailedModules(r *Result) int {
	seen := map[string]bool{}
	for _, e := range r.Errors {
		seen[e.Module] = true
	}
	return len(seen)
}

// mergeMeta combines the metadata of several targets into one report header.
func mergeMeta(rs []*Result, targets []string, started time.Time, all []core.Finding) report.Meta {
	if len(rs) == 1 {
		m := rs[0].Meta
		m.Target = rs[0].Target
		return m
	}
	score, grade := report.Grade(all)
	stats := map[string]int{}
	var mods []string
	seen := map[string]bool{}
	for _, r := range rs {
		for k, v := range r.Meta.Stats {
			stats[k] += v
		}
		for _, m := range r.Modules {
			if !seen[m] {
				seen[m] = true
				mods = append(mods, m)
			}
		}
	}
	return report.Meta{Target: strings.Join(targets, ","), Started: started, Finished: time.Now(), Modules: mods,
		Score: score, Grade: grade, Stats: stats, Lang: i18n.Lang()}
}

// PrintSummary renders the terminal summary (grade, severity bar, module table).
func PrintSummary(w io.Writer, m report.Meta, rs []*Result, color bool) {
	paint := func(code, s string) string {
		if !color || os.Getenv("NO_COLOR") != "" {
			return s
		}
		return code + s + "\x1b[0m"
	}
	gradeColor := map[string]string{"A": "\x1b[32m", "B": "\x1b[32m", "C": "\x1b[33m", "D": "\x1b[33m", "E": "\x1b[31m", "F": "\x1b[1;31m"}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s: %s\n", paint("\x1b[1m", i18n.T("scan.title")), m.Target)
	fmt.Fprintf(w, "%s: %s  (%d/100)\n", i18n.T("scan.grade"), paint(gradeColor[m.Grade], m.Grade), m.Score)
	var all []core.Finding
	failed := map[string]bool{}
	timings := map[string]time.Duration{}
	for _, r := range rs {
		all = append(all, r.Findings...)
		for _, e := range r.Errors {
			failed[e.Module] = true
		}
		for k, v := range r.Timings {
			timings[k] += v
		}
	}
	sum := report.Summarize(all)
	fmt.Fprintf(w, "critical:%d high:%d medium:%d low:%d info:%d\n\n",
		sum[core.Critical], sum[core.High], sum[core.Medium], sum[core.Low], sum[core.Info])
	fmt.Fprintf(w, "%-10s %-9s %-9s %s\n", i18n.T("scan.col.module"), i18n.T("scan.col.findings"), i18n.T("scan.col.time"), i18n.T("scan.col.status"))
	for _, mod := range m.Modules {
		status := i18n.T("scan.status.ok")
		if failed[mod] {
			status = i18n.T("scan.status.failed")
		}
		fmt.Fprintf(w, "%-10s %-9d %-9s %s\n", mod, m.Stats[mod], timings[mod].Round(time.Millisecond), status)
	}
}
