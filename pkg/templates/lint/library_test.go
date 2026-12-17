package lint_test

// OZ-006: the shipped template library meets its acceptance criteria.

import (
	"strings"
	"testing"

	"github.com/atg06/vigil/pkg/templates"
	"github.com/atg06/vigil/pkg/templates/lint"
	templatesfs "github.com/atg06/vigil/templates"
)

func TestOZ006_LibraryMeetsSpec(t *testing.T) {
	issues := lint.Validate("../../../templates")
	for _, is := range issues {
		if is.Severity == lint.Error {
			t.Errorf("library lint error: %s", is.String())
		}
	}
	res := templates.LoadFS(templatesfs.FS, templates.Filter{IncludeIntrusive: true})
	for _, e := range res.Errors {
		t.Errorf("load error: %v", e)
	}
	if len(res.Templates) < 60 {
		t.Fatalf("OZ-006 needs >= 60 templates, have %d", len(res.Templates))
	}
	cats := map[string]bool{}
	for _, tp := range res.Templates {
		if tp.Destructive || tp.Intrusive() {
			t.Errorf("%s: library must be detection-only (destructive/intrusive)", tp.ID)
		}
		if tp.Info.Description == "" {
			t.Errorf("%s: missing description", tp.ID)
		}
		for _, h := range tp.HTTP {
			if h.Method != "" && h.Method != "GET" && h.Method != "HEAD" && h.Method != "OPTIONS" && h.Method != "POST" {
				t.Errorf("%s: unsafe method %s", tp.ID, h.Method)
			}
			for _, p := range h.Path {
				if strings.Contains(strings.ToLower(p), "://") && !strings.HasPrefix(p, "{{") {
					t.Errorf("%s: absolute URL in template path %q (scope lock would block it)", tp.ID, p)
				}
			}
		}
		if i := strings.Index(tp.Path, "/"); i >= 0 {
			cats[strings.Split(strings.TrimPrefix(tp.Path, "./"), "/")[0]] = true
		}
	}
	if len(cats) < 6 {
		t.Errorf("expected >= 6 categories, got %v", cats)
	}
}
