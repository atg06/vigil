// Package secrets scans local directories and git history for hard-coded secrets. OZ-012
package secrets

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
)

// Config tunes a scan. The zero value is usable.
type Config struct {
	Concurrency int      // worker count (default NumCPU)
	MaxFileSize int64    // bytes; larger files are skipped (default 2 MiB)
	Ignore      []string // extra .vigilignore-style patterns
	GitHistory  bool     // also scan `git log -p` output
	Rules       []Rule   // nil = built-in rules
}

// Stats summarises a scan.
type Stats struct {
	Files    int64
	Skipped  int64
	Bytes    int64
	Findings int64
	Commits  int64
	GitSkip  bool // git history requested but git unavailable
	Rules    int
}

const defaultMax = 2 << 20

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".hg": true, ".svn": true}

// Scanner holds compiled rules.
type Scanner struct{ rules []Rule }

// NewScanner compiles rules (nil = built-ins).
func NewScanner(rs []Rule) (*Scanner, error) {
	if rs == nil {
		rs = builtin
	}
	c, err := compileRules(rs)
	if err != nil {
		return nil, err
	}
	return &Scanner{rules: c}, nil
}

// Hit is one detected secret on a line.
type Hit struct {
	Rule    Rule
	Secret  string
	Entropy float64
}

// ScanLine applies all rules to a single line.
func (s *Scanner) ScanLine(line string) []Hit {
	if strings.Contains(line, "vigil:allow") {
		return nil
	}
	low := strings.ToLower(line)
	var hits []Hit
	seen := map[string]bool{}
	for _, r := range s.rules {
		if len(r.Keywords) > 0 {
			ok := false
			for _, k := range r.Keywords {
				if strings.Contains(low, k) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		for _, m := range r.re.FindAllStringSubmatch(line, -1) {
			sec := m[0]
			if r.Group > 0 && r.Group < len(m) {
				sec = m[r.Group]
			}
			if sec == "" || seen[sec] {
				continue
			}
			ent := Entropy(sec)
			if r.Entropy > 0 && ent < r.Entropy {
				continue
			}
			if IsPlaceholder(sec) {
				continue
			}
			seen[sec] = true
			hits = append(hits, Hit{Rule: r, Secret: sec, Entropy: ent})
		}
	}
	return hits
}

// maskLine masks every detected secret of the line, longest first, so that a
// finding for one secret never leaks another secret that sits on the same line.
func maskLine(line string, hits []Hit) string {
	secs := make([]string, 0, len(hits))
	for _, h := range hits {
		if h.Secret != "" {
			secs = append(secs, h.Secret)
		}
	}
	sort.Slice(secs, func(i, j int) bool { return len(secs[i]) > len(secs[j]) })
	for _, sec := range secs {
		line = strings.ReplaceAll(line, sec, Mask(sec))
	}
	return line
}

func (s *Scanner) finding(h Hit, root, matched, line string, extra map[string]string) core.Finding {
	return s.findingAll(h, nil, root, matched, line, extra)
}

func (s *Scanner) findingAll(h Hit, all []Hit, root, matched, line string, extra map[string]string) core.Finding {
	masked := Mask(h.Secret)
	ev := strings.TrimSpace(line)
	if len(all) == 0 {
		all = []Hit{h}
	}
	ev = maskLine(ev, all)
	if len([]rune(ev)) > 200 {
		ev = string([]rune(ev)[:200]) + "…"
	}
	meta := map[string]string{"rule": h.Rule.ID, "entropy": fmt.Sprintf("%.2f", h.Entropy)}
	for k, v := range extra {
		meta[k] = v
	}
	return core.Finding{
		ID:          "secret-" + h.Rule.ID,
		Name:        h.Rule.Name,
		Module:      "secrets",
		Severity:    h.Rule.Severity,
		Target:      root,
		Matched:     matched,
		Description: i18n.T("code.secrets.desc", h.Rule.Name),
		Remediation: i18n.T("code.secrets.fix"),
		Evidence:    core.TruncateEvidence(ev),
		Tags:        []string{"secret", "code"},
		Extracted:   map[string][]string{"secret": {masked}},
		Meta:        meta,
		Timestamp:   time.Now().UTC(),
	}
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// Scan walks root (a directory or a single file) and emits findings to sink.
func Scan(ctx context.Context, root string, cfg Config, sink core.Sink) (*Stats, error) {
	sc, err := NewScanner(cfg.Rules)
	if err != nil {
		return nil, err
	}
	st := &Stats{Rules: len(sc.rules)}
	info, err := os.Stat(root)
	if err != nil {
		return st, err
	}
	max := cfg.MaxFileSize
	if max <= 0 {
		max = defaultMax
	}
	workers := cfg.Concurrency
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	base := root
	if !info.IsDir() {
		base = filepath.Dir(root)
	}
	ig := LoadIgnore(filepath.Join(base, ".vigilignore"))
	for _, p := range cfg.Ignore {
		ig.Add(p)
	}

	paths := make(chan string, 256)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				if ctx.Err() != nil {
					continue
				}
				scanFile(sc, root, base, p, max, st, sink)
			}
		}()
	}

	var walkErr error
	if info.IsDir() {
		walkErr = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				atomic.AddInt64(&st.Skipped, 1)
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(base, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if p != root && (skipDirs[d.Name()] || ig.Match(rel, true)) {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || ig.Match(rel, false) {
				atomic.AddInt64(&st.Skipped, 1)
				return nil
			}
			paths <- p
			return nil
		})
	} else {
		paths <- root
	}
	close(paths)
	wg.Wait()
	if walkErr != nil {
		return st, walkErr
	}

	if cfg.GitHistory {
		scanGitHistory(ctx, sc, root, base, ig, st, sink)
	}
	return st, ctx.Err()
}

func scanFile(sc *Scanner, root, base, p string, max int64, st *Stats, sink core.Sink) {
	fi, err := os.Stat(p)
	if err != nil || fi.Size() > max {
		atomic.AddInt64(&st.Skipped, 1)
		return
	}
	data, err := os.ReadFile(p)
	if err != nil || isBinary(data) {
		atomic.AddInt64(&st.Skipped, 1)
		return
	}
	atomic.AddInt64(&st.Files, 1)
	atomic.AddInt64(&st.Bytes, int64(len(data)))
	rel, _ := filepath.Rel(base, p)
	rel = filepath.ToSlash(rel)
	ln := 0
	rd := bufio.NewReaderSize(bytes.NewReader(data), 64*1024)
	for {
		line, err := rd.ReadString('\n')
		if line != "" {
			ln++
			line = strings.TrimRight(line, "\r\n")
			hits := sc.ScanLine(line)
			for _, h := range hits {
				atomic.AddInt64(&st.Findings, 1)
				sink.Emit(sc.findingAll(h, hits, root, rel+":"+strconv.Itoa(ln), line, nil))
			}
		}
		if err != nil {
			break
		}
	}
}

// scanGitHistory scans added lines of `git log -p`. Silently skipped without git.
func scanGitHistory(ctx context.Context, sc *Scanner, root, base string, ig *Ignore, st *Stats, sink core.Sink) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		st.GitSkip = true
		return
	}
	dir := base
	if chk := exec.CommandContext(ctx, gitBin, "-C", dir, "rev-parse", "--git-dir"); chk.Run() != nil {
		st.GitSkip = true
		return
	}
	cmd := exec.CommandContext(ctx, gitBin, "-C", dir, "log", "-p", "--all", "--no-color", "--no-ext-diff", "--no-textconv", "-U0", "--format=vigilcommit:%H")
	out, err := cmd.StdoutPipe()
	if err != nil {
		st.GitSkip = true
		return
	}
	if err := cmd.Start(); err != nil {
		st.GitSkip = true
		return
	}
	rd := bufio.NewReaderSize(out, 256*1024)
	var commit, file string
	lineNo := 0
	skipFile := false
	for {
		line, err := rd.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "vigilcommit:"):
			commit = strings.TrimPrefix(line, "vigilcommit:")
			atomic.AddInt64(&st.Commits, 1)
		case strings.HasPrefix(line, "+++ "):
			file = strings.TrimPrefix(line, "+++ ")
			file = strings.TrimPrefix(file, "b/")
			skipFile = file == "/dev/null" || ig.Match(file, false) || inSkipDir(file)
		case strings.HasPrefix(line, "@@"):
			lineNo = parseHunkStart(line)
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			if !skipFile && len(line) < 4000 {
				text := line[1:]
				hits := sc.ScanLine(text)
				for _, h := range hits {
					atomic.AddInt64(&st.Findings, 1)
					short := commit
					if len(short) > 7 {
						short = short[:7]
					}
					m := fmt.Sprintf("%s:%d@%s", file, lineNo, short)
					sink.Emit(sc.findingAll(h, hits, root, m, text, map[string]string{"commit": commit, "source": "git-history"}))
				}
			}
			lineNo++
		}
		if err != nil {
			break
		}
	}
	_ = cmd.Wait()
}

func inSkipDir(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if skipDirs[part] {
			return true
		}
	}
	return false
}

// parseHunkStart extracts the new-file start line from "@@ -a,b +c,d @@".
func parseHunkStart(h string) int {
	i := strings.Index(h, "+")
	if i < 0 {
		return 1
	}
	rest := h[i+1:]
	end := strings.IndexAny(rest, ", ")
	if end < 0 {
		end = len(rest)
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 1
	}
	return n
}
