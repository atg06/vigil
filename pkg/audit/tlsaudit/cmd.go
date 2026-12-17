package tlsaudit

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
)

// OZ-010: `vigil tls` command.
func init() {
	cli.Register(cli.Command{Name: "tls", Summary: "tls.summary", Run: run})
}

func run(args []string) int {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	common := cli.CommonFlags(fs)
	host := fs.String("host", "", i18n.T("tls.flag.host"))
	noChain := fs.Bool("no-verify-chain", false, i18n.T("tls.flag.nochain"))
	if err := fs.Parse(args); err != nil {
		return cli.ExitError
	}
	opts := common.Options()
	if err := common.ValidateFormat(); err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	if *host == "" {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", i18n.T("tls.missing_host")))
		return cli.ExitError
	}
	g, err := common.Guard()
	if err == nil {
		err = g.Check(*host)
	}
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	cli.Banner(cli.Stderr, common.Silent)
	col := &core.Collector{}
	started := time.Now()
	rep, err := AuditWith(context.Background(), *host, opts, col, Config{VerifyChain: !*noChain})
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	fs2 := col.Findings()
	if !common.ToStdout() {
		PrintReport(cli.Stdout, rep, fs2)
	}
	wrote, werr := common.WriteReport(fs2, common.NewMeta(*host, []string{"tls"}, started, fs2), func(path string) error {
		b, _ := json.MarshalIndent(map[string]any{"report": rep, "findings": fs2}, "", "  ")
		return os.WriteFile(path, b, 0o644)
	})
	if werr != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", werr))
		return cli.ExitError
	}
	if wrote && common.Output != "" {
		fmt.Fprintln(cli.Stderr, i18n.T("audit.wrote", common.Output))
	}
	return common.ExitCodeFor(fs2)
}

// PrintReport renders the report for a terminal.
func PrintReport(w interface{ Write([]byte) (int, error) }, rep *Report, fs []core.Finding) {
	fmt.Fprintf(w, "%s: %s   %s: %s (%d/100)\n", "Target", rep.Target, i18n.T("tls.grade"), rep.Grade, rep.Score)
	var vs []string
	for _, v := range rep.Versions {
		m := "-"
		if v.Supported {
			m = "+"
		}
		vs = append(vs, v.Name+m)
	}
	fmt.Fprintf(w, "%s: %s\n", i18n.T("tls.versions"), strings.Join(vs, " "))
	if len(rep.Ciphers) > 0 {
		fmt.Fprintf(w, "%s:\n", i18n.T("tls.ciphers"))
		for _, c := range rep.Ciphers {
			fmt.Fprintf(w, "  %s [%s]\n", c.Name, strings.Join(c.Reasons, ","))
		}
	}
	if c := rep.Cert; c != nil {
		fmt.Fprintf(w, "%s: %s | %s | %s %d | %s | until %s\n", i18n.T("tls.cert"), c.Subject, c.Issuer, c.KeyType, c.KeyBits, c.SigAlg, c.NotAfter.UTC().Format("2006-01-02"))
	}
	if len(fs) == 0 {
		fmt.Fprintln(w, i18n.T("cli.no_findings"))
		return
	}
	for _, f := range fs {
		fmt.Fprintf(w, "[%s] %s (%s)\n", f.Severity, f.Name, f.ID)
	}
	fmt.Fprintln(w, i18n.T("cli.findings", len(fs)))
}
