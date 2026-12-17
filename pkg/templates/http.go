package templates

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/atg06/vigil/pkg/netx"
)

// OZ-004: HTTP protocol execution.

// maxPayloadCombos caps payload expansion (templates are meant for small lists).
const maxPayloadCombos = 1000

var safeMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "POST": true}

type httpSpec struct {
	method  string
	url     string
	headers [][2]string
	body    string
	host    string // Host header override
}

type httpResult struct {
	resp *netx.Response
	dump string
}

func (s *httpSpec) cacheKey(redir string) string {
	h := make([]string, len(s.headers))
	for i, kv := range s.headers {
		h[i] = strings.ToLower(kv[0]) + "=" + kv[1]
	}
	sort.Strings(h)
	return "http\x00" + s.method + "\x00" + s.url + "\x00" + s.body + "\x00" + strings.Join(h, "\x01") + "\x00" + s.host + "\x00" + redir
}

// payloadCombos expands payloads per the attack type.
func payloadCombos(p map[string][]string, attack string) ([]map[string]string, error) {
	if len(p) == 0 {
		return []map[string]string{nil}, nil
	}
	names := make([]string, 0, len(p))
	for k := range p {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []map[string]string
	switch attack {
	case "pitchfork":
		n := -1
		for _, k := range names {
			if n < 0 || len(p[k]) < n {
				n = len(p[k])
			}
		}
		for i := 0; i < n; i++ {
			m := map[string]string{}
			for _, k := range names {
				m[k] = p[k][i]
			}
			out = append(out, m)
		}
	case "clusterbomb":
		total := 1
		for _, k := range names {
			total *= len(p[k])
			if total > maxPayloadCombos {
				return nil, fmt.Errorf("clusterbomb payloads expand to more than %d requests", maxPayloadCombos)
			}
		}
		out = []map[string]string{{}}
		for _, k := range names {
			var next []map[string]string
			for _, base := range out {
				for _, v := range p[k] {
					m := make(map[string]string, len(base)+1)
					for a, b := range base {
						m[a] = b
					}
					m[k] = v
					next = append(next, m)
				}
			}
			out = next
		}
	default: // batteringram: the first (sorted) list drives, every name gets the same value
		for _, v := range p[names[0]] {
			m := map[string]string{}
			for _, k := range names {
				m[k] = v
			}
			out = append(out, m)
		}
	}
	if len(out) > maxPayloadCombos {
		return nil, fmt.Errorf("payloads expand to more than %d requests", maxPayloadCombos)
	}
	return out, nil
}

// parseRaw parses a raw HTTP request block: "METHOD PATH [HTTP/1.1]", headers, blank line, body.
func parseRaw(raw string) (method, path string, headers [][2]string, body string, err error) {
	raw = strings.TrimLeft(raw, "\r\n \t")
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, _ := strings.Cut(raw, "\n\n")
	lines := strings.Split(head, "\n")
	first := strings.Fields(lines[0])
	if len(first) < 2 {
		return "", "", nil, "", fmt.Errorf("raw request: invalid request line %q", lines[0])
	}
	method, path = strings.ToUpper(first[0]), first[1]
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) == "" {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return "", "", nil, "", fmt.Errorf("raw request: invalid header line %q", l)
		}
		k = strings.TrimSpace(k)
		if strings.EqualFold(k, "content-length") {
			continue
		}
		headers = append(headers, [2]string{k, strings.TrimSpace(v)})
	}
	return method, path, headers, strings.TrimRight(body, "\n"), nil
}

// resolveURL turns a rendered path into an absolute URL for the target.
func resolveURL(p string, base map[string]any) string {
	low := strings.ToLower(p)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return p
	}
	root := fmt.Sprint(base["RootURL"])
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "?") {
		return root + p
	}
	return root + "/" + p
}

func sameAuthority(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(ua.Host, ub.Host)
}

func isRedirect(code int) bool {
	return code == 301 || code == 302 || code == 303 || code == 307 || code == 308
}

// runHTTP executes one http block; abort=true stops the rest of the template.
func (j *job) runHTTP(r *HTTPRequest) (abort bool) {
	combos, err := payloadCombos(r.Payloads, r.Attack)
	if err != nil {
		j.e.noteError(j, err)
		return false
	}
	for _, combo := range combos {
		vars := copyVars(j.vars)
		for k, v := range combo {
			vars[k] = v
		}
		var specs []*httpSpec
		for _, p := range r.Path {
			s, err := j.buildSpec(r, vars, render(p, vars), "", "", nil, "")
			if err != nil {
				j.e.noteError(j, err)
				continue
			}
			specs = append(specs, s)
		}
		for _, raw := range r.Raw {
			m, p, h, b, err := parseRaw(render(raw, vars))
			if err != nil {
				j.e.noteError(j, err)
				continue
			}
			s, err := j.buildSpec(r, vars, p, m, "", h, b)
			if err != nil {
				j.e.noteError(j, err)
				continue
			}
			specs = append(specs, s)
		}
		for _, s := range specs {
			if j.ctx.Err() != nil {
				return true
			}
			res, err := j.fetch(r, s)
			if err != nil {
				if j.ctx.Err() == nil {
					j.e.noteError(j, err)
				}
				continue
			}
			resp := res.resp
			ec := newHTTPCtx(resp.StatusCode, resp.Header, resp.Body, resp.Raw, res.dump, resp.URL, j.tg.Host, resp.ContentLength, resp.Duration.Seconds(), vars)
			matched, gateOnly := j.evalBlock(&r.Operators, ec, "http", resp.URL, res.dump, resp.Raw)
			if gateOnly && !matched {
				return true
			}
			if matched && !gateOnly && r.StopAtFirstMatch {
				return false
			}
		}
	}
	return false
}

func (j *job) buildSpec(r *HTTPRequest, vars map[string]any, path, rawMethod, _ string, rawHeaders [][2]string, rawBody string) (*httpSpec, error) {
	s := &httpSpec{method: r.Method, body: render(r.Body, vars)}
	if rawMethod != "" {
		s.method, s.body = rawMethod, rawBody
	}
	if s.method == "" {
		s.method = "GET"
	}
	if !safeMethods[s.method] && !(j.tpl.Destructive && j.e.IncludeIntrusive) {
		return nil, fmt.Errorf("method %s is not allowed for non-destructive templates", s.method)
	}
	s.url = resolveURL(path, vars)
	if _, err := url.Parse(s.url); err != nil {
		return nil, fmt.Errorf("invalid request URL %q: %v", s.url, err)
	}
	if !sameAuthority(s.url, fmt.Sprint(vars["RootURL"])) {
		if j.e.Guard == nil {
			return nil, fmt.Errorf("request to %s leaves the target host and no scope guard is configured", s.url)
		}
		if err := j.e.Guard(s.url); err != nil {
			return nil, err
		}
	}
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	add := func(k, v string) {
		if strings.EqualFold(k, "host") {
			s.host = v
		} else {
			s.headers = append(s.headers, [2]string{k, v})
		}
	}
	for _, k := range rawHeaders {
		add(k[0], k[1])
	}
	for _, k := range keys {
		add(render(k, vars), render(r.Headers[k], vars))
	}
	return s, nil
}

func (s *httpSpec) newRequest(ctx context.Context) (*http.Request, error) {
	var body *strings.Reader
	if s.body != "" {
		body = strings.NewReader(s.body)
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, s.method, s.url, body)
	} else {
		req, err = http.NewRequestWithContext(ctx, s.method, s.url, nil)
	}
	if err != nil {
		return nil, err
	}
	for _, kv := range s.headers {
		req.Header.Add(kv[0], kv[1])
	}
	if s.host != "" {
		req.Host = s.host
	}
	return req, nil
}

// fetch performs (or reuses from cache) one HTTP exchange including redirect handling.
func (j *job) fetch(r *HTTPRequest, s *httpSpec) (*httpResult, error) {
	follow := r.Redirects || r.HostRedirects
	max := r.MaxRedirects
	if max <= 0 {
		max = 10
	}
	if max > 20 {
		max = 20
	}
	redir := "0"
	if follow {
		redir = fmt.Sprintf("%d:%v", max, r.HostRedirects)
	}
	v, err, hit := j.e.cache.do(s.cacheKey(redir), func() (any, int64, error) {
		res, err := j.e.doHTTP(j.ctx, s, follow, max, r.HostRedirects)
		if err != nil {
			return nil, 0, err
		}
		return res, int64(len(res.resp.Raw)*2 + len(res.dump)), nil
	})
	if hit {
		atomic.AddInt64(&j.e.cacheHits, 1)
	}
	if err != nil {
		return nil, err
	}
	return v.(*httpResult), nil
}

func (e *Engine) doHTTP(ctx context.Context, s *httpSpec, follow bool, max int, sameHostOnly bool) (*httpResult, error) {
	req, err := s.newRequest(ctx)
	if err != nil {
		return nil, err
	}
	dump := netx.RawRequestDump(req)
	atomic.AddInt64(&e.requests, 1)
	resp, err := e.cl.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	for hops := 0; follow && isRedirect(resp.StatusCode) && hops < max; hops++ {
		loc := resp.Header.Get("Location")
		if loc == "" {
			break
		}
		next, err := req.URL.Parse(loc)
		if err != nil || (next.Scheme != "http" && next.Scheme != "https") {
			break
		}
		if !strings.EqualFold(next.Host, req.URL.Host) {
			if sameHostOnly || e.Guard == nil || e.Guard(next.String()) != nil {
				break
			}
		}
		method, body := req.Method, ""
		if resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 {
			if method != "HEAD" {
				method = "GET"
			}
		} else {
			body = s.body
		}
		ns := &httpSpec{method: method, url: next.String(), headers: s.headers, body: body}
		if strings.EqualFold(next.Host, req.URL.Host) {
			ns.host = s.host
		}
		nreq, err := ns.newRequest(ctx)
		if err != nil {
			break
		}
		atomic.AddInt64(&e.requests, 1)
		nresp, err := e.cl.Do(ctx, nreq)
		if err != nil {
			return nil, err
		}
		req, resp = nreq, nresp
	}
	return &httpResult{resp: resp, dump: dump}, nil
}
