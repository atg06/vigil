package core

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCore_SeverityParseJSON(t *testing.T) {
	for i, n := range []string{"info", "low", "medium", "high", "critical"} {
		s, err := ParseSeverity(strings.ToUpper(n))
		if err != nil || int(s) != i || s.String() != n {
			t.Fatalf("%s: %v %v", n, s, err)
		}
	}
	if _, err := ParseSeverity("x"); err == nil {
		t.Fatal("want error")
	}
	b, _ := json.Marshal(Finding{Severity: High})
	if !strings.Contains(string(b), `"severity":"high"`) {
		t.Fatal(string(b))
	}
	var f Finding
	if err := json.Unmarshal(b, &f); err != nil || f.Severity != High {
		t.Fatal(err, f.Severity)
	}
}

func TestCore_TruncateEvidence(t *testing.T) {
	if TruncateEvidence("abc") != "abc" {
		t.Fatal()
	}
	s := strings.Repeat("ö", 3000)
	o := TruncateEvidence(s)
	if len(o) > MaxEvidence+20 || !strings.HasSuffix(o, "[truncated]") {
		t.Fatal(len(o))
	}
}

func TestCore_CollectorDedupMulti(t *testing.T) {
	c := &Collector{}
	var n int32 // sinks are called concurrently (DedupSink forwards outside its lock)
	d := NewDedupSink(MultiSink{c, FuncSink(func(Finding) { atomic.AddInt32(&n, 1) })})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.Emit(Finding{ID: "a", Matched: "m", Severity: Low})
			d.Emit(Finding{ID: "b", Matched: "m", Severity: Critical})
		}()
	}
	wg.Wait()
	fs := c.Findings()
	if len(fs) != 2 || atomic.LoadInt32(&n) != 2 || fs[0].ID != "b" {
		t.Fatalf("%v %d", fs, n)
	}
	if (Finding{ID: "a", Matched: "m"}).Fingerprint() != fs[1].Fingerprint() {
		t.Fatal("fingerprint")
	}
}

func TestCore_DefaultOptions(t *testing.T) {
	o := DefaultOptions()
	if o.Concurrency != 25 || o.RateLimit != 50 || o.Lang != "en" || o.Timeout.Seconds() != 10 {
		t.Fatal(o)
	}
}
