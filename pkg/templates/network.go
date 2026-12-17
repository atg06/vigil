package templates

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// OZ-005: network (tcp) protocol.

const (
	defaultReadSize = 1024
	maxReadSize     = 1 << 20
	readPatience    = 150 * time.Millisecond
)

type tcpResult struct {
	data  string            // everything received
	sent  string            // everything sent
	named map[string]string // input name -> bytes read after that input
}

// readUpTo reads at most n bytes. It waits up to first for the first byte and only a
// short patience window for more, which fits banner/response protocols.
func readUpTo(conn net.Conn, n int, first time.Duration) []byte {
	if n <= 0 {
		n = defaultReadSize
	}
	if n > maxReadSize {
		n = maxReadSize
	}
	buf := make([]byte, 0, min(n, 4096))
	tmp := make([]byte, min(n, 4096))
	_ = conn.SetReadDeadline(time.Now().Add(first))
	for len(buf) < n {
		m, err := conn.Read(tmp[:min(len(tmp), n-len(buf))])
		buf = append(buf, tmp[:m]...)
		if err != nil {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(readPatience))
	}
	return buf
}

// splitHostPort tolerates "host", "host:port" and "host:" forms.
func splitHostPort(h string) (host, port string) {
	if hh, pp, err := net.SplitHostPort(h); err == nil {
		return hh, pp
	}
	return strings.Trim(h, "[]"), ""
}

// networkAddrs expands the host/port settings into unique dialable addresses.
func (j *job) networkAddrs(r *NetworkRequest) []string {
	var out []string
	seen := map[string]bool{}
	ports := splitList([]string{r.Port})
	for _, h := range r.Host {
		h = strings.TrimSpace(render(h, j.vars))
		if h == "" || strings.Contains(h, "{{") {
			continue
		}
		host, port := splitHostPort(h)
		var use []string
		switch {
		case len(ports) > 0:
			use = ports
		case port != "":
			use = []string{port}
		case j.tg.Port != "":
			use = []string{j.tg.Port}
		}
		for _, p := range use {
			a := net.JoinHostPort(host, p)
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func (j *job) runNetwork(r *NetworkRequest) (abort bool) {
	addrs := j.networkAddrs(r)
	if len(addrs) == 0 {
		j.e.noteError(j, fmt.Errorf("network: no usable host:port (set `port:` or include a port in the target)"))
		return false
	}
	for _, addr := range addrs {
		if j.ctx.Err() != nil {
			return true
		}
		host, _ := splitHostPort(addr)
		if !sameHostName(host, j.tg.Host) {
			if j.e.Guard == nil {
				j.e.noteError(j, fmt.Errorf("network host %q differs from the target and no scope guard is configured", host))
				continue
			}
			if err := j.e.Guard(host); err != nil {
				j.e.noteError(j, err)
				continue
			}
		}
		// inputs are rendered per address so the cache key reflects what is really sent
		inputs := make([]NetworkInput, len(r.Inputs))
		var key strings.Builder
		key.WriteString("tcp\x00" + addr)
		for i, in := range r.Inputs {
			in.Data = render(in.Data, j.vars)
			inputs[i] = in
			fmt.Fprintf(&key, "\x00%s|%s|%d|%s", in.Type, in.Data, in.Read, in.Name)
		}
		size := r.ReadSize
		fmt.Fprintf(&key, "\x00%d", size)
		v, err, hit := j.e.cache.do(key.String(), func() (any, int64, error) {
			atomic.AddInt64(&j.e.requests, 1)
			res, err := j.exchange(addr, inputs, size)
			if err != nil {
				return nil, 0, err
			}
			return res, int64(len(res.data)+len(res.sent)) + 128, nil
		})
		if hit {
			atomic.AddInt64(&j.e.cacheHits, 1)
		}
		if err != nil {
			if j.ctx.Err() == nil {
				j.e.noteError(j, err)
			}
			continue
		}
		res := v.(*tcpResult)
		raw := "--> " + res.sent + "\n<-- " + res.data
		vars := copyVars(j.vars)
		vars["data"], vars["raw"], vars["body"], vars["response"], vars["request"] = res.data, raw, res.data, res.data, res.sent
		vars["host"], vars["address"] = host, addr
		parts := map[string]string{"data": res.data, "raw": raw, "all": raw, "response": res.data, "body": res.data, "request": res.sent}
		for n, d := range res.named {
			vars[n] = d
			parts[strings.ToLower(n)] = d
		}
		ec := &evalCtx{parts: parts, defaultPart: "data", vars: vars, kvals: map[string][]string{}}
		matched, gateOnly := j.evalBlock(&r.Operators, ec, "tcp", addr, res.sent, res.data)
		if gateOnly && !matched {
			return true
		}
	}
	return false
}

func (j *job) exchange(addr string, inputs []NetworkInput, readSize int) (*tcpResult, error) {
	ctx, cancel := context.WithTimeout(j.ctx, j.e.timeout())
	defer cancel()
	conn, err := j.e.dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(j.e.timeout()))
	wait := j.e.timeout()
	if wait > 5*time.Second {
		wait = 5 * time.Second
	}
	res := &tcpResult{named: map[string]string{}}
	var sent, got strings.Builder
	for _, in := range inputs {
		data := []byte(in.Data)
		if in.Type == "hex" {
			if data, err = decodeHex(in.Data); err != nil {
				return nil, fmt.Errorf("network input: invalid hex: %v", err)
			}
		}
		if len(data) > 0 {
			if _, err := conn.Write(data); err != nil {
				return nil, err
			}
			sent.Write(data)
		}
		if in.Read > 0 || in.Name != "" {
			n := in.Read
			if n <= 0 {
				n = readSize
			}
			chunk := string(readUpTo(conn, n, wait))
			got.WriteString(chunk)
			if in.Name != "" {
				res.named[in.Name] = chunk
			}
		}
	}
	got.WriteString(string(readUpTo(conn, readSize, wait)))
	res.sent, res.data = sent.String(), got.String()
	return res, nil
}
