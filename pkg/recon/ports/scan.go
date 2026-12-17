// Package ports is a TCP connect port scanner with banner grabbing and service
// fingerprinting. Detection only. OZ-007
package ports

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
	"github.com/atg06/vigil/pkg/scope"
)

// Banner timing. The total banner budget per open port is BannerTimeout; the
// passive read uses PassiveWait of it, the remainder is for the HTTP HEAD probe.
var (
	BannerTimeout = 2 * time.Second
	PassiveWait   = time.Second
)

// PortResult describes one open TCP port.
type PortResult struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Service    string `json:"service"`
	Version    string `json:"version,omitempty"`
	Banner     string `json:"banner,omitempty"`
	Confidence string `json:"confidence"` // "banner" or "port"
}

// Scan connects to each port of host and returns the open ones sorted by port.
// Findings are emitted to sink (may be nil). On context cancellation the
// partial results and ctx.Err() are returned.
func Scan(ctx context.Context, host string, ports []int, opts core.Options, sink core.Sink) ([]PortResult, error) {
	host = scope.Host(host)
	if host == "" {
		return nil, errors.New("ports: empty host")
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 25
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	private := scope.IsPrivate(host)
	dialer := netx.NewDialer(opts.RateLimit, opts.Timeout)

	jobs := make(chan int)
	var mu sync.Mutex
	var results []PortResult
	var wg sync.WaitGroup
	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if ctx.Err() != nil {
					continue
				}
				conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p)))
				if err != nil {
					continue
				}
				r := inspect(ctx, conn, host, p)
				_ = conn.Close()
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
				if sink != nil {
					sink.Emit(finding(r, private))
				}
			}
		}()
	}
	for _, p := range ports {
		select {
		case jobs <- p:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results, ctx.Err()
}

// inspect grabs a banner (passive first, then an HTTP HEAD on HTTP ports) and
// guesses the service.
func inspect(ctx context.Context, conn net.Conn, host string, port int) PortResult {
	r := PortResult{Host: host, Port: port, Proto: "tcp"}
	banner := grab(ctx, conn, port)
	r.Banner = sanitizeBanner(banner, 256)
	if svc, ver := IdentifyBanner(banner); svc != "" {
		r.Service, r.Version, r.Confidence = svc, ver, "banner"
		return r
	}
	r.Service, r.Confidence = portService[port], "port"
	if r.Service == "" {
		r.Service = "unknown"
	}
	return r
}

func grab(ctx context.Context, conn net.Conn, port int) []byte {
	deadline := time.Now().Add(BannerTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	passive := time.Now().Add(PassiveWait)
	if passive.After(deadline) {
		passive = deadline
	}
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(passive)
	if n, _ := conn.Read(buf); n > 0 {
		return append([]byte(nil), buf[:n]...)
	}
	if !isHTTPPort(port) || ctx.Err() != nil {
		return nil
	}
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n")); err != nil {
		return nil
	}
	_ = conn.SetReadDeadline(deadline)
	var got []byte
	for len(got) < len(buf) {
		n, err := conn.Read(buf[len(got):])
		got = append(got, buf[len(got):len(got)+n]...)
		if strings.Contains(string(got), "\r\n\r\n") || err != nil {
			break
		}
	}
	return got
}

func finding(r PortResult, private bool) core.Finding {
	hostport := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	exposure := "external"
	if private {
		exposure = "internal"
	}
	f := core.Finding{
		Module: "ports", Target: r.Host, Matched: hostport, Timestamp: time.Now(),
		Evidence: core.TruncateEvidence(r.Banner),
		Tags:     []string{"ports", "network", r.Service},
		Meta:     map[string]string{"port": strconv.Itoa(r.Port), "service": r.Service, "confidence": r.Confidence, "exposure": exposure},
	}
	if r.Version != "" {
		f.Meta["version"] = r.Version
	}
	if rk, ok := assess(r.Service, private); ok {
		f.ID, f.Name, f.Severity, f.Description, f.Remediation = "exposed-"+r.Service, rk.name, rk.sev, rk.desc, rk.fix
		f.Tags = append(f.Tags, "exposure", "misconfiguration")
		return f
	}
	f.ID, f.Name, f.Severity = "port-open", "Open TCP port: "+r.Service, core.Info
	f.Description = "TCP port " + strconv.Itoa(r.Port) + " is open (service guess: " + r.Service + ")."
	return f
}
