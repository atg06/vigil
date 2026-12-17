package deps

// OZ-013: version comparison (semver, Go pseudo-versions, PEP 440 subset).

import (
	"strconv"
	"strings"
)

type semver struct {
	nums [3]int64
	pre  []string
	ok   bool
}

func parseSemver(v string) semver {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var s semver
	pre := ""
	if i := strings.IndexByte(v, '-'); i >= 0 {
		pre = v[i+1:]
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) == 0 || v == "" {
		return s
	}
	for i := 0; i < len(parts); i++ {
		n, err := strconv.ParseInt(parts[i], 10, 64)
		if err != nil {
			// "1.2.3.4" extras or non-numeric: treat remainder as unparsable tail
			if i >= 3 {
				break
			}
			return s
		}
		if i < 3 {
			s.nums[i] = n
		}
	}
	if pre != "" {
		s.pre = strings.Split(pre, ".")
	}
	s.ok = true
	return s
}

// CompareSemver returns -1, 0, 1. Unparsable versions fall back to string compare.
func CompareSemver(a, b string) int {
	x, y := parseSemver(a), parseSemver(b)
	if !x.ok || !y.ok {
		return strings.Compare(a, b)
	}
	for i := 0; i < 3; i++ {
		if x.nums[i] != y.nums[i] {
			if x.nums[i] < y.nums[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(x.pre) == 0 && len(y.pre) == 0:
		return 0
	case len(x.pre) == 0:
		return 1
	case len(y.pre) == 0:
		return -1
	}
	for i := 0; i < len(x.pre) && i < len(y.pre); i++ {
		if c := cmpIdent(x.pre[i], y.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(x.pre) < len(y.pre):
		return -1
	case len(x.pre) > len(y.pre):
		return 1
	}
	return 0
}

func cmpIdent(a, b string) int {
	an, aerr := strconv.ParseUint(a, 10, 64)
	bn, berr := strconv.ParseUint(b, 10, 64)
	switch {
	case aerr == nil && berr == nil:
		if an < bn {
			return -1
		} else if an > bn {
			return 1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	}
	return strings.Compare(a, b)
}

type pep struct {
	epoch  int
	rel    []int
	preRk  int // dev-only=-1, a=0, b=1, rc=2, none=3
	preNum int
	post   int // -1 none
	dev    int // -1 none
	ok     bool
}

func parsePEP440(v string) pep {
	s := strings.ToLower(strings.TrimSpace(v))
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	p := pep{preRk: 3, post: -1, dev: -1}
	if i := strings.IndexByte(s, '!'); i >= 0 {
		e, err := strconv.Atoi(s[:i])
		if err != nil {
			return p
		}
		p.epoch = e
		s = s[i+1:]
	}
	i := 0
	for i < len(s) && (s[i] == '.' || (s[i] >= '0' && s[i] <= '9')) {
		i++
	}
	relStr := strings.TrimRight(s[:i], ".")
	if relStr == "" {
		return p
	}
	for _, part := range strings.Split(relStr, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return p
		}
		p.rel = append(p.rel, n)
	}
	rest := strings.NewReplacer("-", ".", "_", ".").Replace(s[i:])
	rest = strings.Trim(rest, ".")
	for rest != "" {
		rest = strings.TrimLeft(rest, ".")
		kind := ""
		for _, k := range []string{"alpha", "beta", "preview", "pre", "post", "rev", "dev", "rc", "a", "b", "c", "r"} {
			if strings.HasPrefix(rest, k) {
				kind = k
				break
			}
		}
		if kind == "" {
			// "1.0-1" style implicit post release
			j := 0
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			if j == 0 {
				return p
			}
			p.post, _ = strconv.Atoi(rest[:j])
			rest = rest[j:]
			continue
		}
		rest = rest[len(kind):]
		rest = strings.TrimLeft(rest, ".")
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		n := 0
		if j > 0 {
			n, _ = strconv.Atoi(rest[:j])
		}
		rest = rest[j:]
		switch kind {
		case "a", "alpha":
			p.preRk, p.preNum = 0, n
		case "b", "beta":
			p.preRk, p.preNum = 1, n
		case "c", "rc", "pre", "preview":
			p.preRk, p.preNum = 2, n
		case "post", "rev", "r":
			p.post = n
		case "dev":
			p.dev = n
		}
	}
	if p.dev >= 0 && p.preRk == 3 && p.post < 0 {
		p.preRk = -1
	}
	p.ok = true
	return p
}

// ComparePEP440 compares two PEP 440 versions (common subset).
func ComparePEP440(a, b string) int {
	x, y := parsePEP440(a), parsePEP440(b)
	if !x.ok || !y.ok {
		return strings.Compare(a, b)
	}
	if x.epoch != y.epoch {
		return sign(x.epoch - y.epoch)
	}
	n := len(x.rel)
	if len(y.rel) > n {
		n = len(y.rel)
	}
	for i := 0; i < n; i++ {
		var p, q int
		if i < len(x.rel) {
			p = x.rel[i]
		}
		if i < len(y.rel) {
			q = y.rel[i]
		}
		if p != q {
			return sign(p - q)
		}
	}
	if x.preRk != y.preRk {
		return sign(x.preRk - y.preRk)
	}
	if x.preNum != y.preNum {
		return sign(x.preNum - y.preNum)
	}
	if x.post != y.post {
		return sign(x.post - y.post)
	}
	// no dev release sorts after dev release
	xd, yd := x.dev, y.dev
	if xd < 0 {
		xd = 1 << 30
	}
	if yd < 0 {
		yd = 1 << 30
	}
	return sign(xd - yd)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// Compare compares versions using the rules of the ecosystem.
func Compare(eco, a, b string) int {
	if eco == "PyPI" {
		return ComparePEP440(a, b)
	}
	return CompareSemver(a, b)
}
