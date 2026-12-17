package templates

import (
	"context"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

func mustParse(t *testing.T, y string) *Template {
	t.Helper()
	tpl, err := Parse([]byte(y), "inline.yaml")
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, y)
	}
	return tpl
}

func newEngine(col *core.Collector) *Engine {
	opts := core.Options{Concurrency: 8, RateLimit: 0, Timeout: 5 * time.Second}
	return &Engine{Client: netx.NewClient(opts), Opts: opts, Sink: col}
}

// run executes the YAML templates against targets and returns sorted findings and stats.
func run(t *testing.T, targets []string, ymls ...string) ([]core.Finding, Stats) {
	t.Helper()
	return runWith(t, nil, targets, ymls...)
}

func runWith(t *testing.T, tweak func(*Engine), targets []string, ymls ...string) ([]core.Finding, Stats) {
	t.Helper()
	var tpls []*Template
	for _, y := range ymls {
		tpls = append(tpls, mustParse(t, y))
	}
	col := &core.Collector{}
	e := newEngine(col)
	if tweak != nil {
		tweak(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := e.Execute(ctx, tpls, targets)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return col.Findings(), st
}

func ids(fs []core.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func hasID(fs []core.Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}
