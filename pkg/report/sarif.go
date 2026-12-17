package report

// OZ-014: SARIF 2.1.0 output.

import (
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/atg06/vigil/pkg/core"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

var securitySeverity = map[core.Severity]string{
	core.Critical: "9.5", core.High: "8.0", core.Medium: "5.5", core.Low: "3.0", core.Info: "0.0",
}

func sarifLevel(s core.Severity) string {
	switch s {
	case core.Critical, core.High:
		return "error"
	case core.Medium:
		return "warning"
	}
	return "note"
}

type sarifMsg struct {
	Text string `json:"text"`
}

func writeSARIF(w io.Writer, fs []core.Finding, m Meta) error {
	var rules []map[string]any
	idx := map[string]int{}
	results := []map[string]any{}
	for _, f := range fs {
		if _, ok := idx[f.ID]; !ok {
			idx[f.ID] = len(rules)
			full := f.Description
			if full == "" {
				full = f.Name
			}
			r := map[string]any{
				"id":                   f.ID,
				"name":                 f.Name,
				"shortDescription":     sarifMsg{f.Name},
				"fullDescription":      sarifMsg{full},
				"defaultConfiguration": map[string]any{"level": sarifLevel(f.Severity)},
				"properties":           map[string]any{"tags": nonNil(f.Tags), "security-severity": securitySeverity[f.Severity]},
			}
			if len(f.References) > 0 {
				r["helpUri"] = f.References[0]
			}
			if f.Remediation != "" {
				r["help"] = map[string]any{"text": f.Remediation, "markdown": f.Remediation}
			}
			rules = append(rules, r)
		}
		msg := f.Name
		if f.Description != "" {
			msg += ": " + f.Description
		}
		res := map[string]any{
			"ruleId":              f.ID,
			"ruleIndex":           idx[f.ID],
			"level":               sarifLevel(f.Severity),
			"message":             sarifMsg{msg},
			"locations":           []any{sarifLocation(f)},
			"partialFingerprints": map[string]string{"vigil/v1": f.Fingerprint()},
			"properties": map[string]any{
				"security-severity": securitySeverity[f.Severity],
				"severity":          f.Severity.String(),
				"module":            f.Module,
				"target":            f.Target,
			},
		}
		results = append(results, res)
	}
	if rules == nil {
		rules = []map[string]any{}
	}
	doc := map[string]any{
		"$schema": sarifSchema,
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           m.Tool,
				"version":        m.Version,
				"informationUri": "https://github.com/atg06/vigil",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	t := append([]string(nil), s...)
	sort.Strings(t)
	return t
}

// fileLine matches "path:line" and the git-history form "path:line@commit".
var fileLine = regexp.MustCompile(`^(.+):(\d+)(?:@[0-9A-Za-z]+)?$`)

var networkModules = map[string]bool{
	"template": true, "ports": true, "tls": true, "posture": true, "probe": true, "subdomain": true,
}

func sarifLocation(f core.Finding) map[string]any {
	uri := f.Matched
	if uri == "" {
		uri = f.Target
	}
	phys := map[string]any{}
	if !strings.Contains(uri, "://") {
		if mm := fileLine.FindStringSubmatch(uri); mm != nil && !networkModules[f.Module] {
			line, _ := strconv.Atoi(mm[2])
			phys["artifactLocation"] = map[string]any{"uri": strings.ReplaceAll(mm[1], `\`, "/")}
			if line > 0 {
				phys["region"] = map[string]any{"startLine": line}
			}
			return map[string]any{"physicalLocation": phys}
		}
		if !networkModules[f.Module] {
			uri = strings.ReplaceAll(uri, `\`, "/")
		}
	}
	phys["artifactLocation"] = map[string]any{"uri": uri}
	return map[string]any{"physicalLocation": phys}
}
