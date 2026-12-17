package subdomain

// OZ-008: `vigil subdomain` command.

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/netx"
	"github.com/atg06/vigil/pkg/recon/internal/out"
)

func init() {
	cli.Register(cli.Command{Name: "subdomain", Summary: "subdomain.summary", Run: run})
}

func run(args []string) int {
	fs := flag.NewFlagSet("subdomain", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	domain := fs.String("d", "", i18n.T("subdomain.flag.d"))
	wl := fs.String("w", "", i18n.T("subdomain.flag.w"))
	passive := fs.Bool("passive", false, i18n.T("subdomain.flag.passive"))
	noBrute := fs.Bool("no-brute", false, i18n.T("subdomain.flag.nobrute"))
	dns := fs.String("dns", "", i18n.T("subdomain.flag.dns"))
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
	if err := cm.ValidateFormat(); err != nil {
		return fail(err)
	}
	if *domain == "" {
		return fail(fmt.Errorf("%s", i18n.T("recon.missing", "-d")))
	}
	guard, err := cm.Guard()
	if err == nil {
		err = guard.Check(*domain)
	}
	if err != nil {
		return fail(err)
	}
	cfg := Config{
		Resolver: NewResolver(*dns, opts.Timeout), SkipBrute: *noBrute,
		Concurrency: opts.Concurrency, RateLimit: opts.RateLimit, Dangling: true,
	}
	if *wl != "" {
		b, err := os.ReadFile(*wl)
		if err != nil {
			return fail(err)
		}
		cfg.Wordlist = ParseWordlist(string(b))
		if cfg.Wordlist == nil {
			cfg.Wordlist = []string{}
		}
	}
	if *passive {
		cfg.Sources = []Source{&CrtSh{Client: netx.NewClient(opts)}}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	col := &core.Collector{}
	started := time.Now()
	res, err := Enumerate(ctx, *domain, cfg, col)
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("recon.interrupted", err))
	}
	if !cm.Silent && !cm.ToStdout() {
		if len(res) == 0 {
			fmt.Fprintln(cli.Stdout, i18n.T("subdomain.none", *domain))
		} else {
			rows := make([][]string, 0, len(res))
			for _, r := range res {
				rows = append(rows, []string{r.Name, strings.Join(r.IPs, ","), r.CNAME, strings.Join(r.Sources, ",")})
			}
			out.Table(cli.Stdout, []string{"SUBDOMAIN", "IPS", "CNAME", "SOURCE"}, rows)
			fmt.Fprintln(cli.Stdout, i18n.T("subdomain.found", len(res), *domain))
		}
	}
	wrote, werr := cm.WriteReport(col.Findings(), cm.NewMeta(*domain, []string{"subdomain"}, started, col.Findings()),
		func(path string) error {
			return out.WriteJSON(path, map[string]any{"domain": *domain, "subdomains": res, "findings": col.Findings()})
		})
	if werr != nil {
		return fail(werr)
	}
	if wrote && cm.Output != "" && !cm.Silent {
		fmt.Fprintln(cli.Stdout, i18n.T("recon.written", cm.Output))
	}
	if err != nil && len(res) == 0 {
		return cli.ExitError
	}
	return cm.ExitCodeFor(col.Findings())
}
