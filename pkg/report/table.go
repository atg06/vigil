package report

// OZ-014: Nuclei-style colored terminal output.

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/atg06/vigil/pkg/core"
)

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
)

var sevColor = map[core.Severity]string{
	core.Critical: "\x1b[1;38;5;199m", // bold magenta-red
	core.High:     "\x1b[31m",
	core.Medium:   "\x1b[33m",
	core.Low:      "\x1b[32m",
	core.Info:     "\x1b[34m",
}

// ColorEnabled reports whether w is a terminal and NO_COLOR is unset.
func ColorEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func paint(on bool, code, s string) string {
	if !on {
		return s
	}
	return code + s + ansiReset
}

// PrintLive prints one finding line for live streaming:
//
//	[id] [module] [severity] matched [name]
func PrintLive(w io.Writer, f core.Finding, color bool) {
	if os.Getenv("NO_COLOR") != "" {
		color = false
	}
	sev := paint(color, sevColor[f.Severity], f.Severity.String())
	line := fmt.Sprintf("%s %s %s %s",
		paint(color, ansiDim, "["+f.ID+"]"),
		paint(color, ansiDim, "["+f.Module+"]"),
		"["+sev+"]",
		f.Matched)
	if f.Name != "" {
		line += " " + paint(color, ansiDim, "["+f.Name+"]")
	}
	for k, v := range f.Extracted {
		line += " " + paint(color, ansiDim, "["+k+"="+strings.Join(v, ",")+"]")
		break
	}
	fmt.Fprintln(w, line)
}

func writeTable(w io.Writer, fs []core.Finding, m Meta) error {
	color := (m.Color || ColorEnabled(w)) && os.Getenv("NO_COLOR") == ""
	l := m.Lang
	fmt.Fprintf(w, "%s %s  %s: %s  %s: %d (%s)\n",
		paint(color, ansiBold, m.Tool), m.Version, tx(l, "target"), m.Target,
		tx(l, "score"), m.Score, paint(color, ansiBold, m.Grade))
	for _, f := range fs {
		PrintLive(w, f, color)
	}
	if len(fs) == 0 {
		fmt.Fprintln(w, tx(l, "no_findings"))
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, summaryBar(Summarize(fs), len(fs), color, l))
	return nil
}

func summaryBar(sum map[core.Severity]int, total int, color bool, lang string) string {
	const width = 40
	var bar, legend strings.Builder
	used := 0
	for s := core.Critical; s >= core.Info; s-- {
		n := sum[s]
		if n == 0 {
			continue
		}
		cells := n * width / max(total, 1)
		if cells == 0 {
			cells = 1
		}
		used += cells
		bar.WriteString(paint(color, sevColor[s], strings.Repeat("█", cells)))
		legend.WriteString(" " + paint(color, sevColor[s], fmt.Sprintf("%s: %d", tx(lang, "sev."+s.String()), n)))
	}
	if used == 0 {
		bar.WriteString(strings.Repeat("░", width))
	}
	return fmt.Sprintf("%s %s:%d%s", bar.String(), tx(lang, "total"), total, legend.String())
}
