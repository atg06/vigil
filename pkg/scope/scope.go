// Package scope implements the scope lock. OZ-002
package scope

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/atg06/vigil/pkg/i18n"
)

type rule struct {
	domain   string // exact host
	suffix   string // wildcard: ".example.com"
	prefix   netip.Prefix
	isPrefix bool
}

// Scope is a set of allowed (and excluded) targets.
type Scope struct {
	allow, deny []rule
}

// Load reads a scope file.
func Load(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// Fail closed: an unparsable line must never be silently dropped, otherwise
	// a malformed "!exclusion" would quietly widen the scope.
	for _, l := range lines {
		if err := checkLine(l); err != nil {
			return nil, err
		}
	}
	return Parse(lines), nil
}

// checkLine reports an error for a non-empty scope line that parseRule rejects.
func checkLine(l string) error {
	raw := l
	if i := strings.Index(l, "#"); i >= 0 {
		l = l[:i]
	}
	l = strings.TrimSpace(l)
	if l == "" {
		return nil
	}
	l = strings.TrimSpace(strings.TrimPrefix(l, "!"))
	if _, ok := parseRule(l); !ok {
		return fmt.Errorf("scope: invalid rule %q", strings.TrimSpace(raw))
	}
	return nil
}

// Parse builds a Scope from lines. '#' comments, '!' excludes.
func Parse(lines []string) *Scope {
	s := &Scope{}
	for _, l := range lines {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		neg := false
		if strings.HasPrefix(l, "!") {
			neg = true
			l = strings.TrimSpace(l[1:])
		}
		r, ok := parseRule(l)
		if !ok {
			continue
		}
		if neg {
			s.deny = append(s.deny, r)
		} else {
			s.allow = append(s.allow, r)
		}
	}
	return s
}

func parseRule(l string) (rule, bool) {
	l = strings.ToLower(l)
	if strings.Contains(l, "/") {
		if p, err := netip.ParsePrefix(l); err == nil {
			return rule{prefix: p.Masked(), isPrefix: true}, true
		}
		return rule{}, false
	}
	if a, err := netip.ParseAddr(l); err == nil {
		return rule{prefix: netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), isPrefix: true}, true
	}
	l = strings.TrimSuffix(l, ".")
	if !validHost(strings.TrimPrefix(l, "*.")) {
		return rule{}, false
	}
	if strings.HasPrefix(l, "*.") {
		return rule{suffix: l[1:]}, len(l) > 2
	}
	return rule{domain: l}, l != ""
}

// Empty reports whether no allow rules exist.
func (s *Scope) Empty() bool { return s == nil || len(s.allow) == 0 }

// validHost reports whether h is a plain ASCII hostname/IP literal. Anything
// else (non-ASCII, spaces, control chars, '@', '\\', '%') is refused so the scope
// check can never disagree with what an HTTP client actually dials (e.g. IDNA
// mapping of fullwidth letters, userinfo tricks).
func validHost(h string) bool {
	if h == "" {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == ':':
		default:
			return false
		}
	}
	return true
}

// Host extracts the lowercase host from a URL, host, host:port or IP. It returns
// "" for anything that is not a plain ASCII host (see validHost). Userinfo
// ("user@host") is ignored exactly like net/url does.
func Host(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	var h string
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return ""
		}
		h = u.Hostname()
	} else {
		if i := strings.IndexAny(t, "/?#"); i >= 0 {
			t = t[:i]
		}
		if i := strings.LastIndex(t, "@"); i >= 0 { // userinfo
			t = t[i+1:]
		}
		if hh, _, err := net.SplitHostPort(t); err == nil {
			t = hh
		}
		h = strings.Trim(t, "[]")
	}
	if i := strings.Index(h, "%"); i >= 0 && strings.Contains(h, ":") { // IPv6 zone only
		h = h[:i]
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if !validHost(h) {
		return ""
	}
	if strings.Contains(h, ":") {
		if _, err := netip.ParseAddr(h); err != nil {
			return ""
		}
	}
	return h
}

func (r rule) match(host string, addr netip.Addr, hasAddr bool) bool {
	switch {
	case r.isPrefix:
		return hasAddr && r.prefix.Contains(addr)
	case r.suffix != "":
		return strings.HasSuffix(host, r.suffix) && len(host) > len(r.suffix)
	default:
		return host == r.domain
	}
}

// Allows reports whether target is in scope.
func (s *Scope) Allows(target string) bool {
	if s == nil {
		return false
	}
	host := Host(target)
	if host == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	hasAddr := err == nil
	if hasAddr {
		addr = addr.Unmap()
	}
	for _, r := range s.deny {
		if r.match(host, addr, hasAddr) {
			return false
		}
	}
	for _, r := range s.allow {
		if r.match(host, addr, hasAddr) {
			return true
		}
	}
	return false
}

// Guard enforces the scope lock.
type Guard struct {
	Scope      *Scope
	Authorized bool
}

// ErrOutOfScope is returned (wrapped text) when a target is refused.
var ErrOutOfScope = errors.New("out of scope")

// Check returns nil if target may be tested.
func (g Guard) Check(target string) error {
	if Host(target) == "" {
		return errors.New(i18n.T("scope.invalid_target", target))
	}
	if g.Scope.Empty() {
		if g.Authorized {
			return nil
		}
		return errors.New(i18n.T("scope.empty"))
	}
	if g.Scope.Allows(target) {
		return nil
	}
	// explicit exclusion message
	host := Host(target)
	addr, err := netip.ParseAddr(host)
	for _, r := range g.Scope.deny {
		if r.match(host, addr.Unmap(), err == nil) {
			return errors.New(i18n.T("scope.excluded", target))
		}
	}
	return errors.New(i18n.T("scope.out", target))
}

// IsPrivate reports whether the target host is loopback/private/link-local (IP literal or "localhost").
func IsPrivate(target string) bool {
	h := Host(target)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}
