package probe

// OZ-009: `vigil probe` command.

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/recon/internal/out"
	"github.com/atg06/vigil/pkg/scope"
)

func init() {
	cli.Register(cli.Command{Name: "probe", Summary: "probe.summary", Run: run})
}

func run(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	u := fs.String("u", "", i18n.T("probe.flag.u"))
	l := fs.String("l", "", i18n.T("probe.flag.l"))
	cm := cli.CommonFlags(fs)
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
	var targets []string
	for _, t := range strings.Split(*u, ",") {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, t)
		}
	}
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
	if err := cm.ValidateFormat(); err != nil {
		return fail(err)
	}
	if len(targets) == 0 {
		return fail(fmt.Errorf("%s", i18n.T("recon.missing", "-u/-l")))
	}
	guard, err := cm.Guard()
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	col := &core.Collector{}
	started := time.Now()
	res, errs := ProbeAllGuarded(ctx, targets, opts, col, guard.Check)
	if !cm.Silent && !cm.ToStdout() {
		if len(res) == 0 {
			fmt.Fprintln(cli.Stdout, i18n.T("probe.none"))
		} else {
			rows := make([][]string, 0, len(res))
			for _, r := range res {
				rows = append(rows, []string{r.FinalURL, strconv.Itoa(r.Status), out.Truncate(r.Title, 40), r.Server, out.Truncate(strings.Join(r.TechNames(), ", "), 60)})
			}
			out.Table(cli.Stdout, []string{"URL", "STATUS", "TITLE", "SERVER", "TECH"}, rows)
		}
		bad := make([]string, 0, len(errs))
		for t := range errs {
			bad = append(bad, t)
		}
		sort.Strings(bad)
		for _, t := range bad {
			fmt.Fprintln(cli.Stderr, i18n.T("cli.error", fmt.Errorf("%s: %v", t, errs[t])))
		}
	}
	errStr := map[string]string{}
	for t, e := range errs {
		errStr[t] = e.Error()
	}
	wrote, werr := cm.WriteReport(col.Findings(), cm.NewMeta(strings.Join(targets, ","), []string{"probe"}, started, col.Findings()),
		func(path string) error {
			return out.WriteJSON(path, map[string]any{"results": res, "errors": errStr, "findings": col.Findings()})
		})
	if werr != nil {
		return fail(werr)
	}
	if wrote && cm.Output != "" && !cm.Silent {
		fmt.Fprintln(cli.Stdout, i18n.T("recon.written", cm.Output))
	}
	if ctx.Err() != nil {
		return cli.ExitError
	}
	return cm.ExitCodeFor(col.Findings())
}
