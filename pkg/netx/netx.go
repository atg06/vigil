// Package netx provides a rate-limited HTTP client and dialer. OZ-003
package netx

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

// Limiter is a token bucket (rate tokens/second, burst = rate).
type Limiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

// NewLimiter creates a limiter; rate <= 0 means unlimited.
func NewLimiter(rate int) *Limiter {
	b := float64(rate)
	if b < 1 {
		b = 1
	}
	return &Limiter{rate: float64(rate), burst: b, tokens: b, last: time.Now()}
}

// Wait blocks until a token is available or ctx is done.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil || l.rate <= 0 {
		return ctx.Err()
	}
	for {
		l.mu.Lock()
		now := time.Now()
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.last = now
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return ctx.Err()
		}
		wait := time.Duration((1 - l.tokens) / l.rate * float64(time.Second))
		l.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Response is a fully read HTTP response.
type Response struct {
	StatusCode    int
	Header        http.Header
	Body          []byte
	Raw           string // status line + headers + body
	URL           string // final URL
	Duration      time.Duration
	ContentLength int64
}

// Config configures a Client.
type Config struct {
	RateLimit       int
	Timeout         time.Duration
	MaxBody         int64
	FollowRedirects bool
	MaxRedirects    int
	// InsecureSkipVerify defaults to true via NewClient: Vigil is an assessment
	// tool and must be able to inspect hosts with broken/self-signed certificates
	// (TLS problems are reported by the tls module, not blocked here).
	InsecureSkipVerify bool
	UserAgent          string
}

// Client wraps http.Client with rate limit, body cap and redirect control.
type Client struct {
	HC              *http.Client
	Limiter         *Limiter
	MaxBody         int64
	FollowRedirects bool
	MaxRedirects    int
	UserAgent       string
	// Guard, when set, vets the URL of every request and every redirect hop
	// before anything is sent (defense in depth for the scope lock).
	Guard  func(target string) error
	dialer *Dialer
}

const maxRedirectsCap = 10

// NewClient builds a client from options (rate, timeout) with safe defaults.
func NewClient(opts core.Options) *Client {
	return NewClientConfig(Config{RateLimit: opts.RateLimit, Timeout: opts.Timeout, InsecureSkipVerify: true})
}

// NewClientConfig builds a client from an explicit Config. Zero MaxBody => 1MB.
func NewClientConfig(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 1 << 20
	}
	if cfg.MaxRedirects <= 0 || cfg.MaxRedirects > maxRedirectsCap {
		cfg.MaxRedirects = maxRedirectsCap
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "vigil/" + core.Version
	}
	c := &Client{
		Limiter: NewLimiter(cfg.RateLimit), MaxBody: cfg.MaxBody, FollowRedirects: cfg.FollowRedirects,
		MaxRedirects: cfg.MaxRedirects, UserAgent: cfg.UserAgent,
		dialer: &Dialer{Limiter: nil, Timeout: cfg.Timeout},
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify}, //nolint:gosec // scanner, see Config
		DialContext:           (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		MaxIdleConnsPerHost:   10,
		DisableCompression:    false,
	}
	c.HC = &http.Client{Transport: tr, Timeout: cfg.Timeout}
	c.HC.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !c.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) >= c.MaxRedirects {
			return fmt.Errorf("stopped after %d redirects", c.MaxRedirects)
		}
		if c.Guard != nil {
			if err := c.Guard(req.URL.String()); err != nil {
				return err
			}
		}
		return nil
	}
	return c
}

// Do sends req honoring rate limit, and reads at most MaxBody bytes.
func (c *Client) Do(ctx context.Context, req *http.Request) (*Response, error) {
	if c.Guard != nil && req.URL != nil {
		if err := c.Guard(req.URL.String()); err != nil {
			return nil, err
		}
	}
	if err := c.Limiter.Wait(ctx); err != nil {
		return nil, err
	}
	req = req.Clone(ctx)
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	start := time.Now()
	resp, err := c.HC.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBody))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	r := &Response{
		StatusCode: resp.StatusCode, Header: resp.Header, Body: body,
		URL: resp.Request.URL.String(), Duration: time.Since(start), ContentLength: resp.ContentLength,
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", resp.Proto, resp.Status)
	_ = resp.Header.Write(&b)
	b.WriteString("\r\n")
	b.Write(body)
	r.Raw = b.String()
	return r, nil
}

// Get is a convenience GET.
func (c *Client) Get(ctx context.Context, url string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(ctx, req)
}

// RawRequestDump renders req as raw HTTP text (body preserved), for evidence.
func RawRequestDump(req *http.Request) string {
	if req == nil {
		return ""
	}
	var saved []byte
	if req.Body != nil {
		saved, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(saved))
	}
	b, err := httputil.DumpRequestOut(req, true)
	if req.Body != nil {
		req.Body = io.NopCloser(bytes.NewReader(saved))
	}
	if err != nil {
		// fall back to manual rendering (DumpRequestOut needs a dialable transport only for some cases)
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, req.URL.RequestURI(), req.URL.Host)
		_ = req.Header.Write(&sb)
		sb.WriteString("\r\n")
		sb.Write(saved)
		return sb.String()
	}
	return string(b)
}

// Dialer is a rate-limited network dialer.
type Dialer struct {
	Limiter *Limiter
	Timeout time.Duration
}

// NewDialer creates a dialer limited to rate dials/second.
func NewDialer(rate int, timeout time.Duration) *Dialer {
	return &Dialer{Limiter: NewLimiter(rate), Timeout: timeout}
}

// DialContext waits for a token then dials.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := d.Limiter.Wait(ctx); err != nil {
		return nil, err
	}
	nd := net.Dialer{Timeout: d.Timeout}
	return nd.DialContext(ctx, network, addr)
}

// Dial dials using the client's limiter.
func (c *Client) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := *c.dialer
	d.Limiter = c.Limiter
	return d.DialContext(ctx, network, addr)
}

// Dial is a package-level, unlimited-by-default convenience using a 10s timeout.
func Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
}
