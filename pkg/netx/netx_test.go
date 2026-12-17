package netx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

func TestOZ003_RateLimit(t *testing.T) {
	l := NewLimiter(20) // burst 20
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 30; i++ {
		if err := l.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	el := time.Since(start)
	if el < 350*time.Millisecond || el > 2*time.Second { // 10 extra tokens @20/s = 0.5s
		t.Fatalf("elapsed %v", el)
	}
	ctx2, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	l2 := NewLimiter(1)
	l2.Wait(ctx)
	if l2.Wait(ctx2) == nil {
		t.Fatal("want ctx error")
	}
}

func TestOZ003_BodyCapUAAndRaw(t *testing.T) {
	var ua atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua.Store(r.UserAgent())
		w.Header().Set("X-Test", "1")
		w.Write([]byte(strings.Repeat("A", 5000)))
	}))
	defer srv.Close()
	c := NewClientConfig(Config{MaxBody: 1000})
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != 1000 || resp.StatusCode != 200 || resp.Header.Get("X-Test") != "1" {
		t.Fatal(len(resp.Body), resp.StatusCode)
	}
	if ua.Load() != "vigil/"+core.Version {
		t.Fatal(ua.Load())
	}
	if !strings.HasPrefix(resp.Raw, "HTTP/1.1 200 OK") || !strings.Contains(resp.Raw, "X-Test: 1") {
		t.Fatal(resp.Raw[:60])
	}
	d := NewClient(core.DefaultOptions())
	if d.MaxBody != 1<<20 {
		t.Fatal(d.MaxBody)
	}
}

func TestOZ003_Redirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/end", 302) })
	mux.HandleFunc("/end", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("done")) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", 302) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()

	c := NewClientConfig(Config{})
	r, err := c.Get(ctx, srv.URL+"/start")
	if err != nil || r.StatusCode != 302 {
		t.Fatal(err, r)
	}
	c = NewClientConfig(Config{FollowRedirects: true})
	r, err = c.Get(ctx, srv.URL+"/start")
	if err != nil || r.StatusCode != 200 || string(r.Body) != "done" || !strings.HasSuffix(r.URL, "/end") {
		t.Fatal(err, r)
	}
	if _, err = c.Get(ctx, srv.URL+"/loop"); err == nil {
		t.Fatal("want redirect limit error")
	}
}

func TestOZ003_ClientRateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := NewClientConfig(Config{RateLimit: 10})
	start := time.Now()
	for i := 0; i < 15; i++ {
		if _, err := c.Get(context.Background(), srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) < 350*time.Millisecond {
		t.Fatal("not limited", time.Since(start))
	}
}

func TestOZ003_RawRequestDumpAndDial(t *testing.T) {
	req, _ := http.NewRequest("POST", "http://example.com/a?b=1", strings.NewReader("x=1"))
	req.Header.Set("X-A", "b")
	out := RawRequestDump(req)
	if !strings.Contains(out, "POST /a?b=1") || !strings.Contains(out, "X-A: b") || !strings.HasSuffix(out, "x=1") {
		t.Fatal(out)
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	conn, err := Dial(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	d := NewDialer(5, time.Second)
	conn, err = d.DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// OZ-003/OZ-002: Client.Guard vets requests and redirect hops.
func TestOZ003_ClientGuard(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusFound)
	}))
	defer redir.Close()
	deny := func(s string) error {
		if strings.Contains(s, srv.Listener.Addr().String()) {
			return errors.New("out of scope")
		}
		return nil
	}
	c := NewClientConfig(Config{FollowRedirects: true, Timeout: 2 * time.Second})
	c.Guard = deny
	if _, err := c.Get(context.Background(), srv.URL); err == nil {
		t.Fatal("direct request should be refused")
	}
	if _, err := c.Get(context.Background(), redir.URL); err == nil {
		t.Fatal("redirect hop should be refused")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("guarded host was contacted")
	}
}
