package secrets

// OZ-012: `vigil secrets` command.

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/cli"
	"github.com/atg06/vigil/pkg/code/internal/tbl"
	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
)

func init() {
	cli.Register(cli.Command{Name: "secrets", Summary: "code.secrets.summary", Run: run})
}

func run(args []string) int {
	fs := flag.NewFlagSet("secrets", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	common := cli.CommonFlags(fs)
	path := fs.String("path", ".", i18n.T("code.flag.path"))
	git := fs.Bool("git-history", false, i18n.T("code.flag.git_history"))
	ign := fs.String("ignore", "", i18n.T("code.flag.ignore"))
	maxSize := fs.Int64("max-size", 0, i18n.T("code.flag.max_size"))
	if err := fs.Parse(args); err != nil {
		return cli.ExitError
	}
	opts := common.Options()
	if err := common.ValidateFormat(); err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	cfg := Config{Concurrency: opts.Concurrency, MaxFileSize: *maxSize, GitHistory: *git}
	for _, p := range strings.Split(*ign, ",") {
		if p = strings.TrimSpace(p); p != "" {
			cfg.Ignore = append(cfg.Ignore, p)
		}
	}
	col := &core.Collector{}
	started := time.Now()
	st, err := Scan(context.Background(), *path, cfg, col)
	if err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", fmt.Sprintf(i18n.T("code.err.path"), *path, err)))
		return cli.ExitError
	}
	fl := col.Findings()
	if _, err := common.WriteReport(fl, common.NewMeta(*path, []string{"secrets"}, started, fl), func(p string) error {
		return WriteJSON(p, common.Format, fl)
	}); err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", fmt.Sprintf(i18n.T("code.err.output"), err)))
		return cli.ExitError
	}
	if !common.Silent && !common.ToStdout() {
		cli.Banner(cli.Stderr, false)
	}
	if common.ToStdout() {
		// report already written to stdout
	} else if len(fl) == 0 {
		fmt.Fprintln(cli.Stdout, i18n.T("code.no_findings"))
	} else {
		rows := make([][]string, 0, len(fl))
		for _, f := range fl {
			rows = append(rows, []string{strings.ToUpper(f.Severity.String()), f.ID, f.Matched, strings.Join(f.Extracted["secret"], ",")})
		}
		tbl.Print(cli.Stdout, []string{i18n.T("code.col.severity"), i18n.T("code.col.rule"), i18n.T("code.col.location"), i18n.T("code.col.secret")}, rows)
	}
	if !common.Silent {
		fmt.Fprintln(cli.Stderr, i18n.T("code.secrets.stats", st.Files, st.Skipped, st.Rules)+"; "+i18n.T("cli.findings", len(fl)))
		if *git {
			if st.GitSkip {
				fmt.Fprintln(cli.Stderr, i18n.T("code.secrets.git_skip"))
			} else {
				fmt.Fprintln(cli.Stderr, i18n.T("code.secrets.git_stats", st.Commits))
			}
		}
	}
	return common.ExitCodeFor(fl)
}

// WriteJSON writes findings to path as a JSON array (or JSONL when format=="jsonl").
func WriteJSON(path, format string, fl []core.Finding) error {
	var b []byte
	if strings.EqualFold(format, "jsonl") {
		var sb strings.Builder
		for _, f := range fl {
			j, err := json.Marshal(f)
			if err != nil {
				return err
			}
			sb.Write(j)
			sb.WriteByte('\n')
		}
		b = []byte(sb.String())
	} else {
		if fl == nil {
			fl = []core.Finding{}
		}
		var err error
		if b, err = json.MarshalIndent(fl, "", "  "); err != nil {
			return err
		}
	}
	return os.WriteFile(path, b, 0o644)
}
