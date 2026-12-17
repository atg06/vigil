package secrets

// OZ-012 safety tests: masking completeness and filesystem containment. Fake data only.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

func TestOZ012_NoSecretLeakAcrossHitsOnSameLine(t *testing.T) {
	a := "gh" + "p_" + rnd(36, 31, alnum)
	b := "gh" + "o_" + rnd(36, 32, alnum)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.env"), []byte("A="+a+" B="+b+"\n"), 0o600)
	col := &core.Collector{}
	if _, err := Scan(context.Background(), dir, Config{}, col); err != nil {
		t.Fatal(err)
	}
	fs := col.Findings()
	if len(fs) < 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		blob, _ := json.Marshal(f)
		for _, sec := range []string{a, b, a[4:], b[4:]} {
			if strings.Contains(string(blob), sec) {
				t.Fatalf("finding %s leaks a full secret (evidence=%q meta=%v)", f.ID, f.Evidence, f.Meta)
			}
		}
	}
}

func TestOZ012_MaskShortSecretsRevealNothing(t *testing.T) {
	if Mask("abcdefgh") != "****" || Mask("abcdefghi") != "abcd****" {
		t.Fatal(Mask("abcdefgh"), Mask("abcdefghi"))
	}
}

// Symlinks (file, dir, loop, escape from root) are never followed.
func TestOZ012_SymlinksNotFollowed(t *testing.T) {
	outside := t.TempDir()
	tok := "gh" + "p_" + rnd(36, 33, alnum)
	os.WriteFile(filepath.Join(outside, "leak.env"), []byte("T="+tok+"\n"), 0o600)
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "ok.txt"), []byte("nothing here\n"), 0o600)
	for name, target := range map[string]string{"dirlink": outside, "filelink": filepath.Join(outside, "leak.env"), "loop": root, "up": ".."} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
	}
	col := &core.Collector{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := Scan(ctx, root, Config{}, col)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Findings()) != 0 || st.Files != 1 {
		t.Fatalf("symlink followed: files=%d findings=%d", st.Files, len(col.Findings()))
	}
}
