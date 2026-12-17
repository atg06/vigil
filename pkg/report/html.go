package report

// OZ-014: single-file, dependency-free HTML report (html/template escaping).

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

//go:embed report.css
var reportCSS string

//go:embed report.js
var reportJS string

//go:embed report.html.tmpl
var reportTmpl string

var gradeColor = map[string]string{
	"A": "#3fb950", "B": "#7ee787", "C": "#e3b341", "D": "#f0883e", "E": "#f85149", "F": "#ff4d94",
}

type htmlFinding struct {
	core.Finding
	SevKey, SevLabel, ModLabel, Search string
	Extra                              []kv
	Refs                               []string
}

type kv struct {
	K string
	V string
}

type modChip struct {
	Key, Label string
	Count      int
}

type sevCard struct {
	Key, Label string
	Count      int
}

type htmlData struct {
	Meta       Meta
	L          map[string]string
	CSS        template.CSS
	JS         template.JS
	Ring       template.HTML
	Bar        template.HTML
	Cards      []sevCard
	Mods       []modChip
	Findings   []htmlFinding
	GradeColor template.CSS
	Duration   string
	Started    string
	Total      int
	Stats      []kv
}

func safeRef(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

func ringSVG(score int, color string) template.HTML {
	const r = 54.0
	const c = 339.292
	dash := c * float64(score) / 100
	return template.HTML(fmt.Sprintf(
		`<svg viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="score %d">`+
			`<circle cx="70" cy="70" r="54" fill="none" stroke="#21262d" stroke-width="12"/>`+
			`<circle cx="70" cy="70" r="54" fill="none" stroke="%s" stroke-width="12" stroke-linecap="round" `+
			`stroke-dasharray="%.1f %.1f" transform="rotate(-90 70 70)"/>`+
			`<text x="70" y="78" text-anchor="middle" font-size="34" font-weight="700" fill="#e6edf3">%d</text></svg>`,
		score, color, dash, c, score))
}

var sevHex = map[core.Severity]string{
	core.Critical: "#ff4d94", core.High: "#f85149", core.Medium: "#e3b341", core.Low: "#3fb950", core.Info: "#58a6ff",
}

func barSVG(sum map[core.Severity]int, total int) template.HTML {
	var b strings.Builder
	b.WriteString(`<svg viewBox="0 0 600 18" width="100%" height="18" preserveAspectRatio="none" role="img">`)
	b.WriteString(`<rect width="600" height="18" rx="9" fill="#21262d"/>`)
	if total > 0 {
		x := 0.0
		for s := core.Critical; s >= core.Info; s-- {
			if sum[s] == 0 {
				continue
			}
			w := 600 * float64(sum[s]) / float64(total)
			fmt.Fprintf(&b, `<rect x="%.2f" width="%.2f" height="18" fill="%s"><title>%s %d</title></rect>`, x, w, sevHex[s], s.String(), sum[s])
			x += w
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

func writeHTML(w io.Writer, fs []core.Finding, m Meta) error {
	l := m.Lang
	L := dict[l]
	sum := Summarize(fs)
	d := htmlData{
		Meta: m, L: L, CSS: template.CSS(reportCSS), JS: template.JS(reportJS), Total: len(fs),
		Ring:       ringSVG(m.Score, gradeColor[m.Grade]),
		Bar:        barSVG(sum, len(fs)),
		GradeColor: template.CSS("color:" + gradeColor[m.Grade]),
	}
	if !m.Started.IsZero() {
		d.Started = m.Started.Format("2006-01-02 15:04:05")
		if !m.Finished.IsZero() {
			d.Duration = m.Finished.Sub(m.Started).Round(time.Millisecond).String()
		}
	}
	for s := core.Critical; s >= core.Info; s-- {
		d.Cards = append(d.Cards, sevCard{s.String(), tx(l, "sev."+s.String()), sum[s]})
	}
	modCount := map[string]int{}
	for _, f := range fs {
		modCount[f.Module]++
	}
	var mods []string
	for k := range modCount {
		mods = append(mods, k)
	}
	sort.Strings(mods)
	for _, k := range mods {
		d.Mods = append(d.Mods, modChip{k, modName(l, k), modCount[k]})
	}
	var sk []string
	for k := range m.Stats {
		sk = append(sk, k)
	}
	sort.Strings(sk)
	for _, k := range sk {
		d.Stats = append(d.Stats, kv{k, fmt.Sprint(m.Stats[k])})
	}
	for _, f := range fs {
		hf := htmlFinding{Finding: f, SevKey: f.Severity.String(), SevLabel: tx(l, "sev."+f.Severity.String()), ModLabel: modName(l, f.Module)}
		hf.Search = strings.ToLower(strings.Join([]string{f.ID, f.Name, f.Module, f.Matched, f.Description, strings.Join(f.Tags, " ")}, " "))
		var ek []string
		for k := range f.Extracted {
			ek = append(ek, k)
		}
		sort.Strings(ek)
		for _, k := range ek {
			hf.Extra = append(hf.Extra, kv{k, strings.Join(f.Extracted[k], ", ")})
		}
		for _, r := range f.References {
			if safeRef(r) {
				hf.Refs = append(hf.Refs, r)
			}
		}
		d.Findings = append(d.Findings, hf)
	}
	t, err := template.New("report").Parse(reportTmpl)
	if err != nil {
		return err
	}
	return t.Execute(w, d)
}
