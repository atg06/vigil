package templates

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/netx"
	"github.com/atg06/vigil/pkg/scope"
	"github.com/atg06/vigil/pkg/templates/lint"
)

// OZ-004 OZ-017: `vigil templates` and `vigil validate` commands.
func init() {
	cli.Register(cli.Command{Name: "templates", Summary: "templates.summary", Run: runTemplates})
	cli.Register(cli.Command{Name: "validate", Summary: "validate.summary", Run: runValidate})
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	*l = append(*l, splitList([]string{v})...)
	return nil
}

func runTemplates(args []string) int {
	fs := flag.NewFlagSet("templates", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	common := cli.CommonFlags(fs)
	var tpaths listFlag
	fs.Var(&tpaths, "t", i18n.T("templates.flag.t"))
	u := fs.String("u", "", i18n.T("templates.flag.u"))
	l := fs.String("l", "", i18n.T("templates.flag.l"))
	sev := fs.String("severity", "", i18n.T("templates.flag.severity"))
	tags := fs.String("tags", "", i18n.T("templates.flag.tags"))
	etags := fs.String("etags", "", i18n.T("templates.flag.etags"))
	ids := fs.String("id", "", i18n.T("templates.flag.id"))
	stats := fs.Bool("stats", false, i18n.T("templates.flag.stats"))
	intrusive := fs.Bool("include-intrusive", false, i18n.T("templates.flag.intrusive"))
	if err := fs.Parse(args); err != nil {
		return cli.ExitError
	}
	opts := common.Options()
	fail := func(err error) int {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}

	if len(tpaths) == 0 {
		if st, err := os.Stat("templates"); err == nil && st.IsDir() {
			tpaths = listFlag{"templates"}
		} else {
			return fail(fmt.Errorf("%s", i18n.T("templates.missing_t")))
		}
	}
	var targets []string
	targets = append(targets, splitList([]string{*u})...)
	if *l != "" {
		b, err := os.ReadFile(*l)
		if err != nil {
			return fail(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				targets = append(targets, line)
			}
		}
	}
	if len(targets) == 0 {
		return fail(fmt.Errorf("%s", i18n.T("templates.missing_target")))
	}
	if err := common.ValidateFormat(); err != nil {
		return fail(fmt.Errorf("%s", i18n.T("templates.bad_format", common.Format)))
	}
	format := strings.ToLower(common.Format)
	if format == "" {
		format = "json"
		if strings.HasSuffix(strings.ToLower(common.Output), ".jsonl") {
			format = "jsonl"
		}
	}
	if _, _, err := common.FailSeverity(); err != nil {
		return fail(err)
	}

	// scope guard: mandatory, every target is checked before anything is sent
	guard, err := common.Guard()
	if err != nil {
		return fail(err)
	}
	for _, t := range targets {
		if err := guard.Check(t); err != nil {
			return fail(err)
		}
		if scope.IsPrivate(t) {
			fmt.Fprintln(cli.Stderr, i18n.T("scope.private_warn", t))
		}
	}

	sevs, err := ParseSeverities(*sev)
	if err != nil {
		return fail(err)
	}
	res := Load(tpaths, Filter{Severities: sevs, Tags: splitList([]string{*tags}), ExcludeTags: splitList([]string{*etags}),
		IDs: splitList([]string{*ids}), IncludeIntrusive: *intrusive})
	for _, e := range res.Errors {
		fmt.Fprintln(cli.Stderr, i18n.T("templates.load_error", e))
	}
	cli.Banner(cli.Stderr, common.Silent)
	if !common.Silent {
		fmt.Fprintln(cli.Stderr, i18n.T("templates.loaded", len(res.Templates), res.Files, res.Filtered, res.Intrusive))
	}
	if len(res.Templates) == 0 {
		return fail(fmt.Errorf("%s", i18n.T("templates.none_loaded")))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	col := &core.Collector{}
	pr := &printer{w: cli.Stdout, color: useColor(cli.Stdout)}
	if common.ToStdout() {
		pr.w = io.Discard // the -format report goes to stdout instead of live lines
	}
	started := time.Now()
	eng := &Engine{
		Client: netx.NewClient(opts), Opts: opts,
		Sink:             core.NewDedupSink(core.MultiSink{col, pr}),
		Guard:            guard.Check,
		IncludeIntrusive: *intrusive,
	}
	st, runErr := eng.Execute(ctx, res.Templates, targets)
	findings := col.Findings()

	wc := *common
	if (format == "json" || format == "jsonl") && wc.Output != "" {
		wc.Format = "" // keep the long-standing findings-array / JSONL file layout
	}
	if wrote, err := wc.WriteReport(findings, common.NewMeta(strings.Join(targets, ","), []string{"template"}, started, findings), func(p string) error {
		return writeFindings(p, format, findings)
	}); err != nil {
		return fail(err)
	} else if wrote && common.Output != "" {
		fmt.Fprintln(cli.Stderr, i18n.T("templates.written", common.Output))
	}
	if *stats {
		fmt.Fprintln(cli.Stderr, i18n.T("templates.stats", st.Templates, st.Targets, st.Jobs, st.Requests, st.CacheHits, st.Matches, st.Errors, st.Duration.Round(1e6)))
		for _, s := range st.ErrorSamples {
			fmt.Fprintln(cli.Stderr, "  - "+s)
		}
	}
	if !common.Silent {
		if len(findings) == 0 {
			fmt.Fprintln(cli.Stderr, i18n.T("cli.no_findings"))
		} else {
			fmt.Fprintln(cli.Stderr, i18n.T("cli.findings", len(findings)))
		}
	}
	if runErr != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("templates.interrupted", runErr))
		return cli.ExitError
	}
	return common.ExitCodeFor(findings)
}

func writeFindings(path, format string, fs []core.Finding) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	var b []byte
	if format == "jsonl" {
		var sb strings.Builder
		for _, f := range fs {
			j, err := json.Marshal(f)
			if err != nil {
				return err
			}
			sb.Write(j)
			sb.WriteByte('\n')
		}
		b = []byte(sb.String())
	} else {
		if fs == nil {
			fs = []core.Finding{}
		}
		j, err := json.MarshalIndent(fs, "", "  ")
		if err != nil {
			return err
		}
		b = append(j, '\n')
	}
	return os.WriteFile(path, b, 0o644)
}

// ---------- terminal output ----------

// useColor honours NO_COLOR, FORCE_COLOR and terminal detection.
func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" {
		return true
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type printer struct {
	mu    sync.Mutex
	w     io.Writer
	color bool
}

func (p *printer) paint(code, s string) string {
	if !p.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func sevColor(s core.Severity) string {
	switch s {
	case core.Low:
		return "32"
	case core.Medium:
		return "33"
	case core.High:
		return "31"
	case core.Critical:
		return "1;37;41"
	}
	return "34"
}

// Line renders one finding Nuclei-style: [id] [protocol] [severity] matched [extracted].
func (p *printer) Line(f core.Finding) string {
	id := f.ID
	if m := f.Meta["matcher-name"]; m != "" {
		id += ":" + m
	}
	proto := f.Meta["protocol"]
	if proto == "" {
		proto = "template"
	}
	var b strings.Builder
	b.WriteString(p.paint("1;36", "["+id+"]"))
	b.WriteString(" " + p.paint("35", "["+proto+"]"))
	b.WriteString(" " + p.paint(sevColor(f.Severity), "["+f.Severity.String()+"]"))
	b.WriteString(" " + f.Matched)
	if len(f.Extracted) > 0 {
		var vals []string
		for _, k := range sortedKeys(f.Extracted) {
			for _, v := range f.Extracted[k] {
				vals = append(vals, fmt.Sprintf("%q", v))
			}
		}
		b.WriteString(" " + p.paint("36", "["+strings.Join(vals, ",")+"]"))
	}
	return b.String()
}

func (p *printer) Emit(f core.Finding) {
	line := p.Line(f)
	p.mu.Lock()
	fmt.Fprintln(p.w, line)
	p.mu.Unlock()
}

func sortedKeys(m map[string][]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	for i := 1; i < len(ks); i++ {
		for j := i; j > 0 && ks[j] < ks[j-1]; j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
	return ks
}

// ---------- validate ----------

func runValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	var tpaths listFlag
	fs.Var(&tpaths, "t", i18n.T("validate.flag.t"))
	strict := fs.Bool("strict", false, i18n.T("validate.flag.strict"))
	asJSON := fs.Bool("json", false, i18n.T("validate.flag.json"))
	lang := fs.String("lang", i18n.Lang(), i18n.T("cli.flag.lang"))
	if err := fs.Parse(args); err != nil {
		return cli.ExitError
	}
	i18n.SetLang(*lang)
	paths := append([]string(nil), tpaths...)
	paths = append(paths, fs.Args()...)
	if len(paths) == 0 {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", i18n.T("validate.missing_t")))
		return cli.ExitError
	}
	var all []lint.Issue
	for _, p := range paths {
		all = append(all, lint.Validate(p)...)
	}
	errs, warns := lint.Count(all)
	files, _ := Files(existing(paths))
	if *asJSON {
		if all == nil {
			all = []lint.Issue{}
		}
		b, _ := json.MarshalIndent(all, "", "  ")
		fmt.Fprintln(cli.Stdout, string(b))
	} else {
		color := useColor(cli.Stdout)
		for _, is := range all {
			s := is.String()
			if color {
				code := "33"
				if is.Severity == lint.Error {
					code = "31"
				}
				s = "\x1b[" + code + "m" + s + "\x1b[0m"
			}
			fmt.Fprintln(cli.Stdout, s)
		}
		if len(all) == 0 {
			fmt.Fprintln(cli.Stdout, i18n.T("validate.ok", len(files)))
		} else {
			fmt.Fprintln(cli.Stdout, i18n.T("validate.summary_line", len(files), errs, warns))
		}
	}
	if errs > 0 || (*strict && warns > 0) {
		return cli.ExitFindings
	}
	return cli.ExitClean
}

func existing(paths []string) []string {
	var out []string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}
