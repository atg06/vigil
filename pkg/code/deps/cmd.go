package deps

// OZ-013: `vigil deps` command.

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
	cli.Register(cli.Command{Name: "deps", Summary: "code.deps.summary", Run: runCmd})
}

func runCmd(args []string) int {
	fs := flag.NewFlagSet("deps", flag.ContinueOnError)
	fs.SetOutput(cli.Stderr)
	common := cli.CommonFlags(fs)
	path := fs.String("path", ".", i18n.T("code.flag.path"))
	dbPath := fs.String("db", "", i18n.T("code.flag.db"))
	sbom := fs.Bool("sbom", false, i18n.T("code.flag.sbom"))
	if err := fs.Parse(args); err != nil {
		return cli.ExitError
	}
	common.Apply()
	if err := common.ValidateFormat(); err != nil {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", err))
		return cli.ExitError
	}
	ctx := context.Background()
	fail := func(msg string) int {
		fmt.Fprintln(cli.Stderr, i18n.T("cli.error", msg))
		return cli.ExitError
	}

	if *sbom {
		pkgs, _, err := Collect(ctx, *path)
		if err != nil {
			return fail(fmt.Sprintf(i18n.T("code.err.path"), *path, err))
		}
		w := cli.Stdout
		if common.Output != "" {
			f, err := os.Create(common.Output)
			if err != nil {
				return fail(fmt.Sprintf(i18n.T("code.err.output"), err))
			}
			defer f.Close()
			w = f
		}
		if err := WriteSBOM(w, pkgs); err != nil {
			return fail(fmt.Sprintf(i18n.T("code.err.output"), err))
		}
		return cli.ExitClean
	}

	var db *DB
	if *dbPath != "" {
		var err error
		if db, err = LoadDB(*dbPath); err != nil {
			return fail(fmt.Sprintf(i18n.T("code.err.db"), err))
		}
	}
	col := &core.Collector{}
	started := time.Now()
	st, err := Scan(ctx, *path, db, col)
	if err != nil {
		return fail(fmt.Sprintf(i18n.T("code.err.path"), *path, err))
	}
	fl := col.Findings()
	if _, err := common.WriteReport(fl, common.NewMeta(*path, []string{"deps"}, started, fl), func(p string) error {
		b, err := json.MarshalIndent(append([]core.Finding{}, fl...), "", "  ")
		if err == nil {
			err = os.WriteFile(p, b, 0o644)
		}
		return err
	}); err != nil {
		return fail(fmt.Sprintf(i18n.T("code.err.output"), err))
	}
	if !common.Silent && !common.ToStdout() {
		cli.Banner(cli.Stderr, false)
		if db == nil {
			fmt.Fprintln(cli.Stderr, i18n.T("code.deps.nodb"))
		}
	}
	if common.ToStdout() {
		// report already written to stdout
	} else if len(fl) == 0 {
		fmt.Fprintln(cli.Stdout, i18n.T("code.no_findings"))
	} else {
		rows := make([][]string, 0, len(fl))
		for _, f := range fl {
			rows = append(rows, []string{strings.ToUpper(f.Severity.String()), f.ID, f.Meta["package"], f.Meta["version"], f.Meta["fixed"], f.Meta["file"]})
		}
		tbl.Print(cli.Stdout, []string{i18n.T("code.col.severity"), i18n.T("code.col.id"), i18n.T("code.col.package"), i18n.T("code.col.version"), i18n.T("code.col.fixed"), "FILE"}, rows)
	}
	if !common.Silent {
		fmt.Fprintln(cli.Stderr, i18n.T("code.deps.stats", st.Packages, st.Files, st.Vulnerable))
	}
	return common.ExitCodeFor(fl)
}
