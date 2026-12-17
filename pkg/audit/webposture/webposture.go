// Package webposture audits HTTP security headers, cookies, CORS and related
// web hygiene of a single URL. Detection only (GET requests). // OZ-011
package webposture

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/netx"
)

// ProbeOrigin is the arbitrary origin used for the CORS reflection test.
const ProbeOrigin = "https://vigil-probe.example"

// Report is the result of Audit. // OZ-011
type Report struct {
	URL      string            `json:"url"`
	Final    string            `json:"finalUrl"`
	Status   int               `json:"status"`
	Score    int               `json:"score"` // 0-100
	Counts   map[string]int    `json:"counts"`
	Headers  map[string]string `json:"headers"`
	Findings int               `json:"findings"`
}

const (
	refOWASPHeaders = "https://owasp.org/www-project-secure-headers/"
	refMDNCSP       = "https://developer.mozilla.org/docs/Web/HTTP/CSP"
	refMDNHSTS      = "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"
	refMDNCookies   = "https://developer.mozilla.org/docs/Web/HTTP/Cookies"
	refMDNCORS      = "https://developer.mozilla.org/docs/Web/HTTP/CORS"
	refOWASPCORS    = "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"
)

type auditor struct {
	url   string
	sink  core.Sink
	all   []core.Finding
	https bool
}

func (a *auditor) emit(id, name string, sev core.Severity, desc, fix, evidence string, refs ...string) {
	f := core.Finding{
		ID: id, Name: name, Module: "posture", Severity: sev, Target: a.url, Matched: a.url,
		Description: desc, Remediation: fix, Evidence: core.TruncateEvidence(evidence),
		References: refs, Tags: []string{"posture", "headers"}, Timestamp: time.Now(),
	}
	a.all = append(a.all, f)
	if a.sink != nil {
		a.sink.Emit(f)
	}
}

// hline renders "Name: value" evidence from a header.
func hline(h http.Header, name string) string {
	if v := h.Get(name); v != "" {
		return name + ": " + v
	}
	return ""
}

// fetch performs a GET following up to 3 same-host redirects manually.
func fetch(ctx context.Context, c *netx.Client, u string, hdr map[string]string) (*netx.Response, string, error) {
	cur := u
	for i := 0; i < 4; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			return nil, cur, err
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(ctx, req)
		if err != nil {
			return nil, cur, err
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && i < 3 {
			if loc := resp.Header.Get("Location"); loc != "" {
				base, _ := url.Parse(cur)
				nu, err := base.Parse(loc)
				if err == nil && nu.Host == base.Host {
					cur = nu.String()
					continue
				}
			}
		}
		return resp, cur, nil
	}
	return nil, cur, fmt.Errorf("redirect loop")
}

// Audit fetches url and evaluates its security posture. // OZ-011
func Audit(ctx context.Context, rawurl string, client *netx.Client, sink core.Sink) (*Report, error) {
	u, err := url.Parse(rawurl)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q (need http:// or https://)", rawurl)
	}
	if client == nil {
		client = netx.NewClient(core.DefaultOptions())
	}
	resp, final, err := fetch(ctx, client, rawurl, nil)
	if err != nil {
		return nil, err
	}
	fu, _ := url.Parse(final)
	a := &auditor{url: rawurl, sink: sink, https: fu.Scheme == "https"}
	h := resp.Header

	a.checkCSP(h)
	a.checkHSTS(h)
	a.checkMisc(h)
	a.checkLeaks(h)
	a.checkCookies(h)
	a.checkForms(resp)
	a.checkCORS(ctx, client, final)
	a.checkRedirect(ctx, client, u)

	rep := &Report{URL: rawurl, Final: final, Status: resp.StatusCode, Counts: map[string]int{}, Headers: map[string]string{}, Findings: len(a.all)}
	for _, n := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Server"} {
		if v := h.Get(n); v != "" {
			rep.Headers[n] = v
		}
	}
	for _, f := range a.all {
		rep.Counts[f.Severity.String()]++
	}
	rep.Score = Score(a.all)
	return rep, nil
}

// Score: 100 minus 20/High (Critical 30), 8/Medium, 3/Low; Info costs nothing; floor 0. // OZ-011
func Score(fs []core.Finding) int {
	s := 100
	for _, f := range fs {
		switch f.Severity {
		case core.Critical:
			s -= 30
		case core.High:
			s -= 20
		case core.Medium:
			s -= 8
		case core.Low:
			s -= 3
		}
	}
	if s < 0 {
		s = 0
	}
	return s
}

// ---- CSP -------------------------------------------------------------

func parseCSP(v string) map[string][]string {
	m := map[string][]string{}
	for _, d := range strings.Split(v, ";") {
		f := strings.Fields(strings.TrimSpace(d))
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if _, dup := m[name]; !dup {
			m[name] = f[1:]
		}
	}
	return m
}

func (a *auditor) checkCSP(h http.Header) {
	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		a.emit("posture-csp-missing", "Content-Security-Policy header missing", core.Medium,
			"No CSP is set, so the browser applies no restriction on script and resource origins; XSS impact is not mitigated.",
			"Define a restrictive Content-Security-Policy, e.g. default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'.",
			"(header absent)", refMDNCSP, refOWASPHeaders)
		return
	}
	ev := hline(h, "Content-Security-Policy")
	d := parseCSP(csp)
	eff := func(name string) ([]string, bool) { // falls back to default-src
		if v, ok := d[name]; ok {
			return v, true
		}
		v, ok := d["default-src"]
		return v, ok
	}
	has := func(vals []string, s string) bool {
		for _, v := range vals {
			if strings.EqualFold(v, s) {
				return true
			}
		}
		return false
	}
	if sv, ok := eff("script-src"); ok {
		if has(sv, "'unsafe-inline'") {
			a.emit("posture-csp-unsafe-inline", "CSP allows 'unsafe-inline' scripts", core.Medium,
				"'unsafe-inline' in script-src defeats CSP protection against injected inline scripts.",
				"Remove 'unsafe-inline'; use nonces or hashes.", ev, refMDNCSP)
		}
		if has(sv, "'unsafe-eval'") {
			a.emit("posture-csp-unsafe-eval", "CSP allows 'unsafe-eval'", core.Medium,
				"'unsafe-eval' permits eval()-style code execution from strings.",
				"Remove 'unsafe-eval' and refactor code that depends on it.", ev, refMDNCSP)
		}
	}
	var wild, plain []string
	names := make([]string, 0, len(d))
	for n := range d {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !strings.HasSuffix(n, "-src") {
			continue
		}
		for _, v := range d[n] {
			lv := strings.ToLower(v)
			switch {
			case lv == "*" && (n == "script-src" || n == "default-src" || n == "object-src" || n == "script-src-elem"):
				wild = append(wild, n)
			case lv == "http:" || strings.HasPrefix(lv, "http://"):
				plain = append(plain, n+" "+v)
			}
		}
	}
	if len(wild) > 0 {
		a.emit("posture-csp-wildcard", "CSP uses a wildcard source", core.Medium,
			"A bare * source in "+strings.Join(wild, ", ")+" allows loading from any origin.",
			"Replace * with explicit origins.", ev, refMDNCSP)
	}
	if len(plain) > 0 {
		a.emit("posture-csp-http-source", "CSP allows plain-HTTP sources", core.Low,
			"Sources over http: can be tampered with in transit: "+strings.Join(plain, ", "),
			"Use https: sources only.", ev, refMDNCSP)
	}
	if _, ok := d["object-src"]; !ok {
		if dv, ok := d["default-src"]; !ok || !has(dv, "'none'") {
			a.emit("posture-csp-object-src", "CSP object-src not restricted", core.Low,
				"Neither object-src nor a default-src 'none' is defined; plugins/objects may load from allowed origins.",
				"Add object-src 'none'.", ev, refMDNCSP)
		}
	}
	if _, ok := d["base-uri"]; !ok {
		a.emit("posture-csp-base-uri", "CSP base-uri missing", core.Low,
			"Without base-uri an injected <base> tag can redirect relative URLs.",
			"Add base-uri 'none' (or 'self').", ev, refMDNCSP)
	}
	if fa, ok := d["frame-ancestors"]; ok && has(fa, "*") {
		a.emit("posture-csp-frame-ancestors-wildcard", "CSP frame-ancestors allows any origin", core.Low,
			"frame-ancestors * lets any site embed this page (clickjacking).",
			"Restrict frame-ancestors to 'self' or trusted origins.", ev, refMDNCSP)
	}
}

// ---- HSTS and misc headers --------------------------------------------

var maxAgeRe = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)`)

func (a *auditor) checkHSTS(h http.Header) {
	if !a.https {
		return
	}
	v := h.Get("Strict-Transport-Security")
	if v == "" {
		a.emit("posture-hsts-missing", "Strict-Transport-Security header missing", core.Medium,
			"Without HSTS browsers may be downgraded to HTTP by an active network attacker.",
			"Send Strict-Transport-Security: max-age=31536000; includeSubDomains.", "(header absent)", refMDNHSTS, refOWASPHeaders)
		return
	}
	ev := hline(h, "Strict-Transport-Security")
	age := -1
	if m := maxAgeRe.FindStringSubmatch(v); m != nil {
		age, _ = strconv.Atoi(m[1])
	}
	if age < 15552000 {
		a.emit("posture-hsts-short", "HSTS max-age is too short", core.Low,
			fmt.Sprintf("max-age is %d seconds; at least 15552000 (180 days) is recommended.", max(age, 0)),
			"Raise max-age to 31536000 or more.", ev, refMDNHSTS)
	}
	lv := strings.ToLower(v)
	if strings.Contains(lv, "includesubdomains") {
		a.emit("posture-hsts-includesubdomains", "HSTS includeSubDomains set", core.Info, "HSTS applies to all subdomains.", "", ev, refMDNHSTS)
	}
	if strings.Contains(lv, "preload") {
		a.emit("posture-hsts-preload", "HSTS preload set", core.Info, "The preload directive is present.", "", ev, refMDNHSTS)
	}
}

func (a *auditor) checkMisc(h http.Header) {
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors") {
		a.emit("posture-clickjacking", "Clickjacking protection missing", core.Low,
			"Neither X-Frame-Options nor CSP frame-ancestors is set; the page can be framed by any site.",
			"Send X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors 'self'.", "(header absent)",
			"https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options", refOWASPHeaders)
	}
	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		a.emit("posture-xcto", "X-Content-Type-Options: nosniff missing", core.Low,
			"Browsers may MIME-sniff responses and execute content as a different type.",
			"Send X-Content-Type-Options: nosniff.", orAbsent(hline(h, "X-Content-Type-Options")),
			"https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options", refOWASPHeaders)
	}
	if h.Get("Referrer-Policy") == "" {
		a.emit("posture-referrer-policy", "Referrer-Policy header missing", core.Low,
			"Full URLs (possibly with tokens) may leak to other origins via Referer.",
			"Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).", "(header absent)",
			"https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy", refOWASPHeaders)
	}
	if h.Get("Permissions-Policy") == "" {
		a.emit("posture-permissions-policy", "Permissions-Policy header missing", core.Info,
			"Browser features (camera, geolocation, ...) are not explicitly restricted.",
			"Send a Permissions-Policy that disables unused features.", "(header absent)",
			"https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy", refOWASPHeaders)
	}
	for _, c := range []struct{ id, name string }{
		{"coop", "Cross-Origin-Opener-Policy"}, {"corp", "Cross-Origin-Resource-Policy"}, {"coep", "Cross-Origin-Embedder-Policy"},
	} {
		if h.Get(c.name) == "" {
			a.emit("posture-"+c.id, c.name+" header missing", core.Info,
				c.name+" is not set; cross-origin isolation is not enforced.",
				"Consider sending "+c.name+" where compatible.", "(header absent)",
				"https://developer.mozilla.org/docs/Web/HTTP/Headers/"+c.name, refOWASPHeaders)
		}
	}
}

func orAbsent(s string) string {
	if s == "" {
		return "(header absent)"
	}
	return s
}

// ---- information leakage ----------------------------------------------

var versionRe = regexp.MustCompile(`\d+\.\d+|/\d`)

func (a *auditor) checkLeaks(h http.Header) {
	if s := h.Get("Server"); s != "" && versionRe.MatchString(s) {
		a.emit("posture-leak-server", "Server header discloses version", core.Low,
			"The Server header reveals software and version, aiding targeted attacks.",
			"Remove the version from the Server header.", hline(h, "Server"), refOWASPHeaders)
	}
	if h.Get("X-Powered-By") != "" {
		a.emit("posture-leak-powered-by", "X-Powered-By header discloses technology", core.Low,
			"X-Powered-By reveals the application framework.", "Remove the X-Powered-By header.", hline(h, "X-Powered-By"), refOWASPHeaders)
	}
	for _, n := range []string{"X-AspNet-Version", "X-AspNetMvc-Version"} {
		if h.Get(n) != "" {
			a.emit("posture-leak-aspnet", n+" header discloses version", core.Low,
				n+" reveals the ASP.NET version.", "Disable version headers (enableVersionHeader=false).", hline(h, n), refOWASPHeaders)
		}
	}
}

// ---- cookies ----------------------------------------------------------

var sessionNameRe = regexp.MustCompile(`(?i)(sess|sid|auth|token|jwt|login|csrf|xsrf|remember|user)`)

func (a *auditor) checkCookies(h http.Header) {
	for _, line := range h.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil || c.Name == "" {
			continue
		}
		ev := "Set-Cookie: " + redactCookie(line)
		session := sessionNameRe.MatchString(c.Name)
		if a.https && !c.Secure {
			a.emit("posture-cookie-secure", "Cookie "+c.Name+" without Secure flag", core.Low,
				"The cookie can be sent over unencrypted HTTP.", "Add the Secure attribute.", ev, refMDNCookies)
		}
		if !c.HttpOnly {
			sev := core.Low
			if session {
				sev = core.Medium
			}
			a.emit("posture-cookie-httponly", "Cookie "+c.Name+" without HttpOnly flag", sev,
				"The cookie is readable from JavaScript; XSS can steal it.", "Add the HttpOnly attribute.", ev, refMDNCookies)
		}
		switch {
		case c.SameSite == 0:
			a.emit("posture-cookie-samesite", "Cookie "+c.Name+" without SameSite attribute", core.Low,
				"No SameSite attribute; behaviour depends on browser defaults (CSRF exposure).", "Add SameSite=Lax or Strict.", ev, refMDNCookies)
		case c.SameSite == http.SameSiteNoneMode && !c.Secure:
			a.emit("posture-cookie-samesite-none", "Cookie "+c.Name+" has SameSite=None without Secure", core.Medium,
				"SameSite=None requires Secure; browsers reject or downgrade such cookies and it exposes cross-site sending.",
				"Add Secure or use SameSite=Lax.", ev, refMDNCookies)
		}
	}
}

// redactCookie hides the cookie value, keeping attributes.
func redactCookie(line string) string {
	i := strings.Index(line, "=")
	if i < 0 {
		return line
	}
	j := strings.Index(line[i:], ";")
	if j < 0 {
		return line[:i+1] + "<redacted>"
	}
	return line[:i+1] + "<redacted>" + line[i+j:]
}

// ---- forms ------------------------------------------------------------

var formActionRe = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*["']?\s*(http://[^"'\s>]+)`)

func (a *auditor) checkForms(resp *netx.Response) {
	seen := map[string]bool{}
	for _, m := range formActionRe.FindAllStringSubmatch(string(resp.Body), 20) {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		a.emit("posture-form-insecure-action", "Form submits over plain HTTP", core.Low,
			"A form posts to an http:// URL, exposing submitted data in transit.",
			"Use https:// (or a relative URL on an HTTPS page) for form actions.", m[0], "https://owasp.org/www-project-top-ten/")
	}
}

// ---- CORS -------------------------------------------------------------

func (a *auditor) checkCORS(ctx context.Context, c *netx.Client, target string) {
	test := func(origin string) http.Header {
		r, _, err := fetch(ctx, c, target, map[string]string{"Origin": origin})
		if err != nil {
			return nil
		}
		return r.Header
	}
	if h := test(ProbeOrigin); h != nil {
		acao, acac := h.Get("Access-Control-Allow-Origin"), strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true")
		ev := "Origin: " + ProbeOrigin + "\n" + hline(h, "Access-Control-Allow-Origin")
		if acac {
			ev += "\nAccess-Control-Allow-Credentials: true"
		}
		switch {
		case acao == ProbeOrigin && acac:
			a.emit("posture-cors-reflect-credentials", "CORS reflects arbitrary Origin with credentials", core.High,
				"Any website can read authenticated responses of this endpoint.",
				"Validate Origin against an allow-list; never combine reflection with Allow-Credentials.", ev, refMDNCORS, refOWASPCORS)
		case acao == ProbeOrigin:
			a.emit("posture-cors-reflect", "CORS reflects arbitrary Origin", core.Medium,
				"The server echoes any Origin in Access-Control-Allow-Origin.",
				"Validate Origin against an explicit allow-list.", ev, refMDNCORS, refOWASPCORS)
		case acao == "*" && acac:
			a.emit("posture-cors-wildcard-credentials", "CORS wildcard origin with credentials", core.Medium,
				"Access-Control-Allow-Origin: * combined with Allow-Credentials: true is an invalid, risky configuration.",
				"Use specific origins when credentials are needed.", ev, refMDNCORS)
		}
	}
	if h := test("null"); h != nil && h.Get("Access-Control-Allow-Origin") == "null" {
		ev := "Origin: null\n" + hline(h, "Access-Control-Allow-Origin")
		a.emit("posture-cors-null", "CORS accepts the null origin", core.Medium,
			"Sandboxed iframes and local files send Origin: null; trusting it lets attackers bypass the allow-list.",
			"Do not allow the null origin.", ev, refMDNCORS, refOWASPCORS)
	}
}

// ---- HTTP -> HTTPS redirect -------------------------------------------

func (a *auditor) checkRedirect(ctx context.Context, c *netx.Client, u *url.URL) {
	check := func(target string) (checked bool, ok bool, ev string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return false, false, ""
		}
		r, err := c.Do(ctx, req)
		if err != nil {
			return false, false, ""
		}
		loc := r.Header.Get("Location")
		ev = fmt.Sprintf("GET %s -> %d", target, r.StatusCode)
		if loc != "" {
			ev += "\nLocation: " + loc
		}
		return true, r.StatusCode >= 300 && r.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://"), ev
	}
	var target string
	switch {
	case u.Scheme == "http":
		target = u.String()
	case u.Port() == "" || u.Port() == "443":
		target = "http://" + u.Hostname() + "/" // default ports only; others cannot be inferred
	default:
		return
	}
	if checked, ok, ev := check(target); checked && !ok {
		a.emit("posture-no-https-redirect", "HTTP does not redirect to HTTPS", core.Low,
			"Plain-HTTP requests are served (or not redirected) instead of being sent to HTTPS.",
			"Redirect all HTTP traffic to HTTPS with a 301 and enable HSTS.", ev, refMDNHSTS)
	}
}
