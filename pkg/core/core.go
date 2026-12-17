// Package core holds the shared types every Vigil module uses.
// OZ-core: common contract (Severity, Finding, Sink, Options).
package core

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Version is the Vigil release version.
const Version = "0.1.0"

// MaxEvidence is the maximum evidence size in bytes.
const MaxEvidence = 2048

// Severity of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity parses a severity name (case-insensitive).
func ParseSeverity(v string) (Severity, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	for i, n := range sevNames {
		if n == v {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q", v)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	p, err := ParseSeverity(str)
	if err != nil {
		return err
	}
	*s = p
	return nil
}

// Finding is a single detection result.
type Finding struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Module      string              `json:"module"`
	Severity    Severity            `json:"severity"`
	Target      string              `json:"target"`
	Matched     string              `json:"matched"`
	Description string              `json:"description,omitempty"`
	Remediation string              `json:"remediation,omitempty"`
	Evidence    string              `json:"evidence,omitempty"`
	Tags        []string            `json:"tags,omitempty"`
	References  []string            `json:"references,omitempty"`
	Extracted   map[string][]string `json:"extracted,omitempty"`
	Meta        map[string]string   `json:"meta,omitempty"`
	Timestamp   time.Time           `json:"timestamp"`
}

// Fingerprint returns a short stable hash of ID+Matched.
func (f Finding) Fingerprint() string {
	h := sha1.Sum([]byte(f.ID + "\x00" + f.Matched))
	return hex.EncodeToString(h[:])[:12]
}

// TruncateEvidence trims s to MaxEvidence bytes (valid UTF-8 boundary).
func TruncateEvidence(s string) string {
	if len(s) <= MaxEvidence {
		return s
	}
	cut := MaxEvidence
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…[truncated]"
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// Sink receives findings; implementations must be concurrency-safe.
type Sink interface{ Emit(Finding) }

// FuncSink adapts a function to a Sink.
type FuncSink func(Finding)

func (f FuncSink) Emit(x Finding) { f(x) }

// MultiSink fans out to several sinks.
type MultiSink []Sink

func (m MultiSink) Emit(f Finding) {
	for _, s := range m {
		if s != nil {
			s.Emit(f)
		}
	}
}

// Collector is a thread-safe in-memory sink.
type Collector struct {
	mu sync.Mutex
	fs []Finding
}

func (c *Collector) Emit(f Finding) {
	c.mu.Lock()
	c.fs = append(c.fs, f)
	c.mu.Unlock()
}

// Findings returns a sorted copy: severity desc, then target, ID, matched.
func (c *Collector) Findings() []Finding {
	c.mu.Lock()
	out := make([]Finding, len(c.fs))
	copy(out, c.fs)
	c.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Matched < b.Matched
	})
	return out
}

// DedupSink forwards each unique fingerprint once.
type DedupSink struct {
	Next Sink
	mu   sync.Mutex
	seen map[string]struct{}
}

func NewDedupSink(next Sink) *DedupSink { return &DedupSink{Next: next} }

func (d *DedupSink) Emit(f Finding) {
	fp := f.Fingerprint()
	d.mu.Lock()
	if d.seen == nil {
		d.seen = map[string]struct{}{}
	}
	if _, ok := d.seen[fp]; ok {
		d.mu.Unlock()
		return
	}
	d.seen[fp] = struct{}{}
	d.mu.Unlock()
	if d.Next != nil {
		d.Next.Emit(f)
	}
}

// Options are common runtime options.
type Options struct {
	Concurrency int
	RateLimit   int
	Timeout     time.Duration
	Lang        string
	Verbose     bool
}

// DefaultOptions returns the safe defaults.
func DefaultOptions() Options {
	return Options{Concurrency: 25, RateLimit: 50, Timeout: 10 * time.Second, Lang: "en"}
}
