// Package report renders findings as terminal table, JSON, JSONL, SARIF 2.1.0,
// Markdown and a single-file HTML report. OZ-014
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

// Meta describes a scan run. OZ-014
type Meta struct {
	Tool     string         `json:"tool"`
	Version  string         `json:"version"`
	Target   string         `json:"target"`
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"`
	Modules  []string       `json:"modules,omitempty"`
	Score    int            `json:"score"`
	Grade    string         `json:"grade"`
	Stats    map[string]int `json:"stats,omitempty"`
	Lang     string         `json:"lang,omitempty"`
	// Color forces ANSI colors in the table format (NO_COLOR still wins).
	Color bool `json:"-"`
}

// Formats lists the supported output formats.
var Formats = []string{"table", "json", "jsonl", "sarif", "md", "html"}

// FormatFromPath guesses a format from a file extension ("" when unknown).
func FormatFromPath(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return "json"
	case ".jsonl", ".ndjson":
		return "jsonl"
	case ".sarif":
		return "sarif"
	case ".md", ".markdown":
		return "md"
	case ".html", ".htm":
		return "html"
	case ".txt", ".log":
		return "table"
	}
	return ""
}

var penalty = map[core.Severity]float64{
	core.Critical: 25, core.High: 12, core.Medium: 5, core.Low: 1, core.Info: 0,
}

// Grade computes the security score and letter grade.
//
// Start at 100; subtract Critical 25, High 12, Medium 5, Low 1, Info 0 per
// finding. For repeated finding IDs the first occurrence counts fully and each
// further one counts half. The score is clamped at 0.
// Grades: A>=90, B>=80, C>=65, D>=50, E>=35, otherwise F.
func Grade(findings []core.Finding) (int, string) {
	seen := map[string]bool{}
	loss := 0.0
	for _, f := range findings {
		p := penalty[f.Severity]
		if seen[f.ID] {
			p /= 2
		}
		seen[f.ID] = true
		loss += p
	}
	score := int(math.Round(100 - loss))
	if score < 0 {
		score = 0
	}
	return score, gradeFor(score)
}

func gradeFor(s int) string {
	switch {
	case s >= 90:
		return "A"
	case s >= 80:
		return "B"
	case s >= 65:
		return "C"
	case s >= 50:
		return "D"
	case s >= 35:
		return "E"
	}
	return "F"
}

// Summarize counts findings per severity (all severities present).
func Summarize(findings []core.Finding) map[core.Severity]int {
	m := map[core.Severity]int{}
	for s := core.Info; s <= core.Critical; s++ {
		m[s] = 0
	}
	for _, f := range findings {
		m[f.Severity]++
	}
	return m
}

// SortFindings returns a sorted copy: severity desc, module, id, matched.
func SortFindings(findings []core.Finding) []core.Finding {
	out := make([]core.Finding, len(findings))
	copy(out, findings)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Matched < b.Matched
	})
	return out
}

// normalize fills defaults in meta without mutating the caller's copy.
func normalize(findings []core.Finding, m Meta) Meta {
	if m.Tool == "" {
		m.Tool = "vigil"
	}
	if m.Version == "" {
		m.Version = core.Version
	}
	if m.Grade == "" {
		m.Score, m.Grade = Grade(findings)
	}
	if m.Lang != "tr" {
		m.Lang = "en"
	}
	if len(m.Modules) == 0 {
		seen := map[string]bool{}
		for _, f := range findings {
			if f.Module != "" && !seen[f.Module] {
				seen[f.Module] = true
				m.Modules = append(m.Modules, f.Module)
			}
		}
		sort.Strings(m.Modules)
	}
	return m
}

// Write renders findings in the given format to w.
func Write(w io.Writer, format string, findings []core.Finding, meta Meta) error {
	fs := SortFindings(findings)
	meta = normalize(fs, meta)
	switch strings.ToLower(format) {
	case "table", "txt", "text":
		return writeTable(w, fs, meta)
	case "json":
		return writeJSON(w, fs, meta)
	case "jsonl", "ndjson":
		return writeJSONL(w, fs)
	case "sarif":
		return writeSARIF(w, fs, meta)
	case "md", "markdown":
		return writeMarkdown(w, fs, meta)
	case "html", "htm":
		return writeHTML(w, fs, meta)
	}
	return fmt.Errorf("report: unknown format %q (want %s)", format, strings.Join(Formats, "|"))
}

// WriteFile renders to a file; an empty format is guessed from the path.
func WriteFile(path, format string, findings []core.Finding, meta Meta) error {
	if format == "" {
		format = FormatFromPath(path)
		if format == "" {
			return fmt.Errorf("report: cannot guess format from %q", path)
		}
	}
	var buf bytes.Buffer
	if err := Write(&buf, format, findings, meta); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func writeJSON(w io.Writer, fs []core.Finding, m Meta) error {
	if fs == nil {
		fs = []core.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Meta     Meta           `json:"meta"`
		Summary  map[string]int `json:"summary"`
		Findings []core.Finding `json:"findings"`
	}{m, summaryByName(fs), fs})
}

func summaryByName(fs []core.Finding) map[string]int {
	out := map[string]int{}
	for s, n := range Summarize(fs) {
		out[s.String()] = n
	}
	return out
}

func writeJSONL(w io.Writer, fs []core.Finding) error {
	enc := json.NewEncoder(w)
	for _, f := range fs {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	return nil
}
