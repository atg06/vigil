package report

// OZ-014: Markdown output.

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/atg06/vigil/pkg/core"
)

func fenceFor(s string) string {
	n, run := 3, 0
	for _, c := range s {
		if c == '`' {
			run++
			if run >= n {
				n = run + 1
			}
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", n)
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	return mdEsc(s)
}

var mdEscaper = strings.NewReplacer("<", "&lt;", ">", "&gt;", "\r\n", " ", "\n", " ", "\r", " ")

// mdEsc neutralises raw HTML and line breaks in attacker-influenced text
// (response data, URLs, third-party template text) before it enters Markdown.
func mdEsc(s string) string { return mdEscaper.Replace(s) }

func writeMarkdown(w io.Writer, fs []core.Finding, m Meta) error {
	l := m.Lang
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", m.Tool, tx(l, "title"))
	fmt.Fprintf(&b, "- **%s:** %s\n- **%s:** %d (%s)\n", tx(l, "target"), mdEsc(m.Target), tx(l, "score"), m.Score, m.Grade)
	if !m.Started.IsZero() {
		fmt.Fprintf(&b, "- **%s:** %s\n", tx(l, "started"), m.Started.Format("2006-01-02 15:04:05 MST"))
	}
	if !m.Finished.IsZero() {
		fmt.Fprintf(&b, "- **%s:** %s\n", tx(l, "finished"), m.Finished.Format("2006-01-02 15:04:05 MST"))
	}
	if len(m.Modules) > 0 {
		fmt.Fprintf(&b, "- **%s:** %s\n", tx(l, "modules"), strings.Join(m.Modules, ", "))
	}
	fmt.Fprintf(&b, "\n## %s\n\n| %s | %s |\n|---|---:|\n", tx(l, "summary"), tx(l, "severity"), tx(l, "count"))
	sum := Summarize(fs)
	for s := core.Critical; s >= core.Info; s-- {
		fmt.Fprintf(&b, "| %s | %d |\n", tx(l, "sev."+s.String()), sum[s])
	}
	fmt.Fprintf(&b, "| **%s** | **%d** |\n", tx(l, "total"), len(fs))

	byMod := map[string][]core.Finding{}
	var mods []string
	for _, f := range fs {
		if _, ok := byMod[f.Module]; !ok {
			mods = append(mods, f.Module)
		}
		byMod[f.Module] = append(byMod[f.Module], f)
	}
	sort.Strings(mods)
	if len(fs) == 0 {
		fmt.Fprintf(&b, "\n%s\n", tx(l, "no_findings"))
	}
	for _, mod := range mods {
		fmt.Fprintf(&b, "\n## %s (%d)\n", modName(l, mod), len(byMod[mod]))
		for _, f := range byMod[mod] {
			fmt.Fprintf(&b, "\n### [%s] %s\n\n", strings.ToUpper(tx(l, "sev."+f.Severity.String())), mdEsc(f.Name))
			fmt.Fprintf(&b, "- **%s:** `%s`\n- **%s:** %s\n", tx(l, "id"), mdEsc(f.ID), tx(l, "matched"), mdEsc(f.Matched))
			if len(f.Tags) > 0 {
				fmt.Fprintf(&b, "- **%s:** %s\n", tx(l, "tags"), mdEsc(strings.Join(f.Tags, ", ")))
			}
			if f.Description != "" {
				fmt.Fprintf(&b, "\n**%s:** %s\n", tx(l, "description"), mdEsc(f.Description))
			}
			if f.Evidence != "" {
				fe := fenceFor(f.Evidence)
				fmt.Fprintf(&b, "\n**%s:**\n\n%s\n%s\n%s\n", tx(l, "evidence"), fe, f.Evidence, fe)
			}
			if len(f.Extracted) > 0 {
				keys := make([]string, 0, len(f.Extracted))
				for k := range f.Extracted {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				fmt.Fprintf(&b, "\n**%s:**\n\n", tx(l, "extracted"))
				for _, k := range keys {
					fmt.Fprintf(&b, "- %s: %s\n", mdCell(k), mdCell(strings.Join(f.Extracted[k], ", ")))
				}
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "\n**%s:** %s\n", tx(l, "remediation"), mdEsc(f.Remediation))
			}
			if len(f.References) > 0 {
				fmt.Fprintf(&b, "\n**%s:**\n\n", tx(l, "references"))
				for _, r := range f.References {
					fmt.Fprintf(&b, "- <%s>\n", mdEsc(r))
				}
			}
		}
	}
	fmt.Fprintf(&b, "\n---\n%s %s %s\n", tx(l, "generated"), m.Tool, m.Version)
	_, err := io.WriteString(w, b.String())
	return err
}
