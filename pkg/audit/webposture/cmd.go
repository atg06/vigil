package webposture

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/netx"
)

// OZ-011: `vigil posture` command.
func init() {
	cli.Register(cli.Command{Name: "posture", Summary: "posture.summary", Run: run})
}

func run(args []string) int {
	fs := flag.NewFlagSet("posture", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	common := cli.CommonFlags(fs)
	u := fs.String("u", "", i18n.T("posture.flag.url"))
	if err := fs.Parse(args); err != nil {
		return cli.ExitError
	}
	opts := common.Options()
	if err := common.ValidateFormat(); err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	if *u == "" {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", i18n.T("posture.missing")))
		return cli.ExitError
	}
	g, err := common.Guard()
	if err == nil {
		err = g.Check(*u)
	}
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	cli.Banner(cli.Stderr, common.Silent)
	col := &core.Collector{}
	started := time.Now()
	rep, err := Audit(context.Background(), *u, netx.NewClient(opts), col)
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	found := col.Findings()
	if !common.ToStdout() {
		PrintReport(cli.Stdout, rep, found)
	}
	wrote, werr := common.WriteReport(found, common.NewMeta(*u, []string{"posture"}, started, found), func(path string) error {
		b, _ := json.MarshalIndent(map[string]any{"report": rep, "findings": found}, "", "  ")
		return os.WriteFile(path, b, 0o644)
	})
	if werr != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", werr))
		return cli.ExitError
	}
	if wrote && common.Output != "" {
		fmt.Fprintln(cli.Stderr, i18n.T("audit.wrote", common.Output))
	}
	return common.ExitCodeFor(found)
}

// PrintReport renders the report for a terminal.
func PrintReport(w io.Writer, rep *Report, fs []core.Finding) {
	fmt.Fprintf(w, "%s [%d]  %s: %d/100\n", rep.Final, rep.Status, i18n.T("posture.score"), rep.Score)
	if len(fs) == 0 {
		fmt.Fprintln(w, i18n.T("cli.no_findings"))
		return
	}
	for _, f := range fs {
		fmt.Fprintf(w, "[%s] %s (%s)\n", f.Severity, f.Name, f.ID)
	}
	fmt.Fprintln(w, i18n.T("cli.findings", len(fs)))
}
