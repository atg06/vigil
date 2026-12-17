package ports

// OZ-007: `vigil ports` command.

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/recon/internal/out"
	"github.com/atg06/vigil/pkg/scope"
)

func init() {
	cli.Register(cli.Command{Name: "ports", Summary: "ports.summary", Run: run})
}

func run(args []string) int {
	fs := flag.NewFlagSet("ports", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	host := fs.String("host", "", i18n.T("ports.flag.host"))
	spec := fs.String("p", "top100", i18n.T("ports.flag.p"))
	cm := cli.CommonFlags(fs)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return cli.ExitClean
		}
		return cli.ExitError
	}
	opts := cm.Options()
	if err := cm.ValidateFormat(); err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	if *host == "" {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", i18n.T("recon.missing", "-host")))
		return cli.ExitError
	}
	guard, err := cm.Guard()
	if err == nil {
		err = guard.Check(*host)
	}
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	if scope.IsPrivate(*host) {
		fmt.Fprintln(cli.Stderr, i18n.T("scope.private_warn", *host))
	}
	plist, err := ParsePorts(*spec)
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	col := &core.Collector{}
	res, err := Scan(ctx, *host, plist, opts, col)
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("recon.interrupted", err))
	}
	started := time.Now().Add(-time.Millisecond)
	if !cm.Silent && !cm.ToStdout() {
		if len(res) == 0 {
			fmt.Fprintln(cli.Stdout, i18n.T("ports.none", *host))
		} else {
			rows := make([][]string, 0, len(res))
			for _, r := range res {
				rows = append(rows, []string{strconv.Itoa(r.Port) + "/" + r.Proto, r.Service, r.Version, out.Truncate(r.Banner, 60)})
			}
			out.Table(cli.Stdout, []string{"PORT", "SERVICE", "VERSION", "BANNER"}, rows)
			fmt.Fprintln(cli.Stdout, i18n.T("ports.open", len(res), *host))
		}
		for _, f := range col.Findings() {
			if f.Severity > core.Info {
				fmt.Fprintf(cli.Stdout, "[%s] %s %s\n", f.Severity, f.Name, f.Matched)
			}
		}
	}
	payload := map[string]any{"host": *host, "ports": res, "findings": col.Findings()}
	wrote, werr := cm.WriteReport(col.Findings(), cm.NewMeta(*host, []string{"ports"}, started, col.Findings()),
		func(path string) error { return out.WriteJSON(path, payload) })
	if werr != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", werr))
		return cli.ExitError
	}
	if wrote && cm.Output != "" && !cm.Silent {
		fmt.Fprintln(cli.Stdout, i18n.T("recon.written", cm.Output))
	}
	if err != nil {
		return cli.ExitError
	}
	return cm.ExitCodeFor(col.Findings())
}
