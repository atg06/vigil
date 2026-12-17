// Package probe fingerprints HTTP services: status, title, server, redirect
// chain and technology detection from an embedded signature database. OZ-009
package probe

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/atg06/vigil/pkg/netx"
)

//go:embed signatures.json
var signaturesJSON []byte

// Tech is a detected technology.
type Tech struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Version    string `json:"version,omitempty"`
	Confidence string `json:"confidence"` // "detected" or "implied"
	Evidence   string `json:"evidence,omitempty"`
}

func (t Tech) String() string {
	if t.Version != "" {
		return t.Name + " " + t.Version
	}
	return t.Name
}

type rawSig struct {
	Name     string            `json:"name"`
	Category string            `json:"category"`
	Headers  map[string]string `json:"headers"`
	Cookies  map[string]string `json:"cookies"`
	Body     []string          `json:"body"`
	Meta     map[string]string `json:"meta"`
	Implies  []string          `json:"implies"`
}

type kv struct {
	key string // header name / meta name (lowercase) / cookie-name regex
	re  *regexp.Regexp
	kre *regexp.Regexp // cookie name regex
}

type compiledSig struct {
	rawSig
	headers []kv
	cookies []kv
	meta    []kv
	body    []*regexp.Regexp
}

var (
	sigOnce sync.Once
	sigs    []compiledSig
	sigErr  error
)

func ci(p string) (*regexp.Regexp, error) {
	return regexp.Compile("(?i)" + p)
}

func loadSigs() ([]compiledSig, error) {
	sigOnce.Do(func() {
		var raws []rawSig
		if err := json.Unmarshal(signaturesJSON, &raws); err != nil {
			sigErr = fmt.Errorf("signatures.json: %w", err)
			return
		}
		for _, r := range raws {
			c := compiledSig{rawSig: r}
			for k, v := range r.Headers {
				re, err := ci(v)
				if err != nil {
					sigErr = fmt.Errorf("signature %s header %s: %w", r.Name, k, err)
					return
				}
				c.headers = append(c.headers, kv{key: http.CanonicalHeaderKey(k), re: re})
			}
			for k, v := range r.Cookies {
				kre, err1 := regexp.Compile("(?i)^(?:" + k + ")$")
				re, err2 := ci(v)
				if err1 != nil || err2 != nil {
					sigErr = fmt.Errorf("signature %s cookie %s invalid regex", r.Name, k)
					return
				}
				c.cookies = append(c.cookies, kv{key: k, kre: kre, re: re})
			}
			for k, v := range r.Meta {
				re, err := ci(v)
				if err != nil {
					sigErr = fmt.Errorf("signature %s meta %s: %w", r.Name, k, err)
					return
				}
				c.meta = append(c.meta, kv{key: strings.ToLower(k), re: re})
			}
			for _, b := range r.Body {
				re, err := ci(b)
				if err != nil {
					sigErr = fmt.Errorf("signature %s body: %w", r.Name, err)
					return
				}
				c.body = append(c.body, re)
			}
			sort.Slice(c.headers, func(i, j int) bool { return c.headers[i].key < c.headers[j].key })
			sort.Slice(c.cookies, func(i, j int) bool { return c.cookies[i].key < c.cookies[j].key })
			sort.Slice(c.meta, func(i, j int) bool { return c.meta[i].key < c.meta[j].key })
			sigs = append(sigs, c)
		}
	})
	return sigs, sigErr
}

// SignatureCount returns the number of embedded technology signatures.
func SignatureCount() int {
	s, _ := loadSigs()
	return len(s)
}

func firstGroup(m []string) string {
	for _, g := range m[1:] {
		if g != "" {
			return strings.TrimSpace(g)
		}
	}
	return ""
}

var (
	metaTagRe  = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	attrRe     = regexp.MustCompile(`(?is)([a-z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	titleRe    = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	spaceRe    = regexp.MustCompile(`\s+`)
	cookieName = regexp.MustCompile(`^\s*([^=;\s]+)\s*=\s*([^;]*)`)
)

// parseMeta returns lowercase meta name/property -> content (first wins).
func parseMeta(body string) map[string]string {
	out := map[string]string{}
	for _, tag := range metaTagRe.FindAllString(body, 200) {
		var name, content string
		hasContent := false
		for _, a := range attrRe.FindAllStringSubmatch(tag, -1) {
			val := a[2] + a[3] + a[4]
			switch strings.ToLower(a[1]) {
			case "name", "property", "http-equiv":
				if name == "" {
					name = strings.ToLower(val)
				}
			case "content":
				content, hasContent = html.UnescapeString(val), true
			}
		}
		if name != "" && hasContent {
			if _, ok := out[name]; !ok {
				out[name] = content
			}
		}
	}
	return out
}

func parseCookies(h http.Header) map[string]string {
	out := map[string]string{}
	for _, c := range h.Values("Set-Cookie") {
		if m := cookieName.FindStringSubmatch(c); m != nil {
			out[m[1]] = m[2]
		}
	}
	return out
}

// DetectTech detects technologies from response headers, cookies, meta tags and body.
func DetectTech(resp *netx.Response) []Tech {
	if resp == nil {
		return nil
	}
	ss, err := loadSigs()
	if err != nil {
		return nil
	}
	body := string(resp.Body)
	if len(body) > 512*1024 {
		body = body[:512*1024]
	}
	meta := parseMeta(body)
	cookies := parseCookies(resp.Header)

	found := map[string]*Tech{}
	var order []string
	for _, s := range ss {
		var ev, ver string
		hit := func(e string, m []string) {
			if ev == "" {
				ev = e
			}
			if ver == "" && len(m) > 1 {
				ver = firstGroup(m)
			}
		}
		for _, h := range s.headers {
			vals := resp.Header.Values(h.key)
			if len(vals) == 0 {
				continue
			}
			v := strings.Join(vals, ", ")
			if m := h.re.FindStringSubmatch(v); m != nil {
				hit("header "+h.key+": "+truncate(v, 80), m)
			}
		}
		for _, c := range s.cookies {
			for name, val := range cookies {
				if c.kre.MatchString(name) {
					if m := c.re.FindStringSubmatch(val); m != nil {
						hit("cookie "+name, m)
					}
				}
			}
		}
		for _, mm := range s.meta {
			if v, ok := meta[mm.key]; ok {
				if m := mm.re.FindStringSubmatch(v); m != nil {
					hit("meta "+mm.key+"="+truncate(v, 80), m)
				}
			}
		}
		for _, re := range s.body {
			if m := re.FindStringSubmatch(body); m != nil {
				hit("body "+truncate(m[0], 60), m)
			}
		}
		if ev != "" {
			found[s.Name] = &Tech{Name: s.Name, Category: s.Category, Version: ver, Confidence: "detected", Evidence: ev}
			order = append(order, s.Name)
		}
	}
	// implied technologies
	cat := map[string]string{}
	imp := map[string][]string{}
	for _, s := range ss {
		cat[s.Name] = s.Category
		imp[s.Name] = s.Implies
	}
	for i := 0; i < len(order); i++ {
		for _, im := range imp[order[i]] {
			if _, ok := found[im]; !ok {
				found[im] = &Tech{Name: im, Category: cat[im], Confidence: "implied", Evidence: "implied by " + order[i]}
				order = append(order, im)
			}
		}
	}
	out := make([]Tech, 0, len(found))
	for _, n := range order {
		out = append(out, *found[n])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Confidence == "detected") != (out[j].Confidence == "detected") {
			return out[i].Confidence == "detected"
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func truncate(s string, n int) string {
	s = spaceRe.ReplaceAllString(strings.TrimSpace(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// extractTitle returns the page title (unescaped, whitespace collapsed, max 200 chars).
func extractTitle(body []byte) string {
	b := body
	if len(b) > 256*1024 {
		b = b[:256*1024]
	}
	m := titleRe.FindSubmatch(b)
	if m == nil {
		return ""
	}
	t := spaceRe.ReplaceAllString(strings.TrimSpace(html.UnescapeString(string(m[1]))), " ")
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200])
	}
	return t
}
