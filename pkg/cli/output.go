package cli

// OZ-018: shared report output for every scanning command.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/report"
)

// ToStdout reports whether -format was given without -o: the command should
// print the report in that format on stdout instead of its native display.
func (c *Common) ToStdout() bool { return c.Format != "" && c.Output == "" }

// ValidateFormat checks -format early (before any network work).
func (c *Common) ValidateFormat() error {
	if c.Format == "" {
		return nil
	}
	for _, f := range report.Formats {
		if strings.EqualFold(f, c.Format) {
			return nil
		}
	}
	return fmt.Errorf("unknown format %q (want %s)", c.Format, strings.Join(report.Formats, "|"))
}

// NewMeta builds the report metadata for a finished run.
func (c *Common) NewMeta(target string, modules []string, started time.Time, findings []core.Finding) report.Meta {
	score, grade := report.Grade(findings)
	return report.Meta{
		Target: target, Started: started, Finished: time.Now(), Modules: modules,
		Score: score, Grade: grade, Lang: i18n.Lang(),
	}
}

// WriteReport writes the unified report through pkg/report.
//
//   - -format without -o: the report goes to stdout.
//   - -o with an explicit -format, or an extension of html/sarif/md/jsonl/txt:
//     pkg/report.WriteFile.
//   - -o with a .json (or unknown) extension and no -format: legacy is called
//     when non-nil (the command's richer JSON document), otherwise report JSON.
//
// It returns true when something was written.
func (c *Common) WriteReport(findings []core.Finding, meta report.Meta, legacy func(path string) error) (bool, error) {
	if err := c.ValidateFormat(); err != nil {
		return false, err
	}
	if c.Output == "" {
		if c.Format == "" {
			return false, nil
		}
		meta.Color = report.ColorEnabled(Stdout)
		return true, report.Write(Stdout, strings.ToLower(c.Format), findings, meta)
	}
	if dir := filepath.Dir(c.Output); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return false, err
		}
	}
	format := strings.ToLower(c.Format)
	if format == "" {
		format = report.FormatFromPath(c.Output)
		if (format == "" || format == "json") && legacy != nil {
			return true, legacy(c.Output)
		}
		if format == "" {
			format = "json"
		}
	}
	return true, report.WriteFile(c.Output, format, findings, meta)
}
