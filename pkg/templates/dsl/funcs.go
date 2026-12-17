package dsl

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type funcDef struct {
	min, max int // max < 0: variadic
	fn       func(args []any) (any, error)
}

var funcs map[string]funcDef

func init() {
	funcs = map[string]funcDef{
		"contains":         {2, 2, fnContains},
		"contains_all":     {2, -1, fnContainsAll},
		"contains_any":     {2, -1, fnContainsAny},
		"regex":            {2, 2, fnRegex},
		"len":              {1, 1, fnLen},
		"to_lower":         {1, 1, str1(strings.ToLower)},
		"to_upper":         {1, 1, str1(strings.ToUpper)},
		"trim_space":       {1, 1, str1(strings.TrimSpace)},
		"trim":             {2, 2, fnTrim},
		"trim_prefix":      {2, 2, str2(strings.TrimPrefix)},
		"trim_suffix":      {2, 2, str2(strings.TrimSuffix)},
		"starts_with":      {2, -1, fnAffix(strings.HasPrefix)},
		"ends_with":        {2, -1, fnAffix(strings.HasSuffix)},
		"replace":          {3, 3, fnReplace},
		"replace_regex":    {3, 3, fnReplaceRegex},
		"base64":           {1, 1, str1(func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) })},
		"base64_py":        {1, 1, str1(base64Py)},
		"base64_decode":    {1, 1, fnBase64Decode},
		"md5":              {1, 1, str1(func(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) })},
		"sha1":             {1, 1, str1(func(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) })},
		"sha256":           {1, 1, str1(func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) })},
		"hex_encode":       {1, 1, str1(func(s string) string { return hex.EncodeToString([]byte(s)) })},
		"hex_decode":       {1, 1, fnHexDecode},
		"url_encode":       {1, 1, str1(url.QueryEscape)},
		"url_decode":       {1, 1, fnURLDecode},
		"concat":           {1, -1, fnConcat},
		"split":            {2, 2, fnSplit},
		"join":             {2, -1, fnJoin},
		"mmh3":             {1, 1, str1(func(s string) string { return strconv.FormatInt(int64(int32(Murmur3([]byte(s), 0))), 10) })},
		"compare_versions": {2, -1, fnCompareVersions},
		"to_string":        {1, 1, func(a []any) (any, error) { return Format(a[0]), nil }},
		"to_number":        {1, 1, fnToNumber},
		"substr":           {2, 3, fnSubstr},
		"count": {2, 2, func(a []any) (any, error) {
			s, t := asStr(a[0]), asStr(a[1])
			if t == "" {
				return 0.0, nil
			}
			return float64(strings.Count(s, t)), nil
		}},
	}
}

func asStr(v any) string { return Format(v) }

func str1(f func(string) string) func([]any) (any, error) {
	return func(a []any) (any, error) { return f(asStr(a[0])), nil }
}

func str2(f func(string, string) string) func([]any) (any, error) {
	return func(a []any) (any, error) { return f(asStr(a[0]), asStr(a[1])), nil }
}

func fnContains(a []any) (any, error) {
	if l, ok := a[0].([]string); ok {
		want := asStr(a[1])
		for _, e := range l {
			if e == want {
				return true, nil
			}
		}
		return false, nil
	}
	return strings.Contains(asStr(a[0]), asStr(a[1])), nil
}

func fnContainsAll(a []any) (any, error) {
	for _, s := range a[1:] {
		r, _ := fnContains([]any{a[0], s})
		if !r.(bool) {
			return false, nil
		}
	}
	return true, nil
}

func fnContainsAny(a []any) (any, error) {
	for _, s := range a[1:] {
		r, _ := fnContains([]any{a[0], s})
		if r.(bool) {
			return true, nil
		}
	}
	return false, nil
}

func fnRegex(a []any) (any, error) {
	re, err := compileRegex(asStr(a[0]))
	if err != nil {
		return nil, err
	}
	return re.MatchString(asStr(a[1])), nil
}

func fnLen(a []any) (any, error) {
	if l, ok := a[0].([]string); ok {
		return float64(len(l)), nil
	}
	return float64(len(asStr(a[0]))), nil
}

func fnTrim(a []any) (any, error) { return strings.Trim(asStr(a[0]), asStr(a[1])), nil }

func fnAffix(f func(string, string) bool) func([]any) (any, error) {
	return func(a []any) (any, error) {
		s := asStr(a[0])
		for _, p := range a[1:] {
			if f(s, asStr(p)) {
				return true, nil
			}
		}
		return false, nil
	}
}

func fnReplace(a []any) (any, error) {
	return strings.ReplaceAll(asStr(a[0]), asStr(a[1]), asStr(a[2])), nil
}

func fnReplaceRegex(a []any) (any, error) {
	re, err := compileRegex(asStr(a[1]))
	if err != nil {
		return nil, err
	}
	return re.ReplaceAllString(asStr(a[0]), asStr(a[2])), nil
}

func fnBase64Decode(a []any) (any, error) {
	s := strings.TrimSpace(asStr(a[0]))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return nil, fmt.Errorf("invalid base64 input")
}

// base64Py mimics python's base64.encodebytes (76-column lines, trailing newline),
// which is the input format of the Shodan/favicon mmh3 hash.
func base64Py(s string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteByte('\n')
		enc = enc[76:]
	}
	if len(enc) > 0 {
		b.WriteString(enc)
		b.WriteByte('\n')
	}
	return b.String()
}

func fnHexDecode(a []any) (any, error) {
	b, err := hex.DecodeString(strings.TrimSpace(asStr(a[0])))
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

func fnURLDecode(a []any) (any, error) {
	s, err := url.QueryUnescape(asStr(a[0]))
	if err != nil {
		return nil, err
	}
	return s, nil
}

func fnConcat(a []any) (any, error) {
	var b strings.Builder
	for _, x := range a {
		b.WriteString(asStr(x))
	}
	return b.String(), nil
}

func fnSplit(a []any) (any, error) {
	s, sep := asStr(a[0]), asStr(a[1])
	if sep == "" {
		return nil, fmt.Errorf("empty separator")
	}
	return strings.Split(s, sep), nil
}

func fnJoin(a []any) (any, error) {
	sep := asStr(a[0])
	var parts []string
	for _, x := range a[1:] {
		if l, ok := x.([]string); ok {
			parts = append(parts, l...)
		} else {
			parts = append(parts, asStr(x))
		}
	}
	return strings.Join(parts, sep), nil
}

func fnToNumber(a []any) (any, error) {
	if f, ok := toNum(a[0]); ok {
		return f, nil
	}
	return nil, fmt.Errorf("cannot convert %q to number", asStr(a[0]))
}

func fnSubstr(a []any) (any, error) {
	s := asStr(a[0])
	st, ok := toNum(a[1])
	if !ok {
		return nil, fmt.Errorf("start must be a number")
	}
	start := int(st)
	end := len(s)
	if len(a) == 3 {
		e, ok := toNum(a[2])
		if !ok {
			return nil, fmt.Errorf("end must be a number")
		}
		end = int(e)
	}
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	if start > end {
		return "", nil
	}
	return s[start:end], nil
}

// Murmur3 is MurmurHash3 x86 32-bit.
func Murmur3(data []byte, seed uint32) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := seed
	n := len(data) / 4
	for i := 0; i < n; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
		h = h<<13 | h>>19
		h = h*5 + 0xe6546b64
	}
	tail := data[n*4:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// ---------- compare_versions ----------

type version struct {
	nums []int
	pre  string
}

func parseVersion(s string) (version, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v version
	if i := strings.IndexByte(s, '-'); i >= 0 {
		v.pre = s[i+1:]
		s = s[:i]
	}
	if s == "" {
		return v, fmt.Errorf("empty version")
	}
	for _, p := range strings.Split(s, ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, fmt.Errorf("invalid version %q", s)
		}
		v.nums = append(v.nums, n)
	}
	return v, nil
}

func cmpVersion(a, b version) int {
	n := len(a.nums)
	if len(b.nums) > n {
		n = len(b.nums)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(a.nums) {
			x = a.nums[i]
		}
		if i < len(b.nums) {
			y = b.nums[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.pre == b.pre:
		return 0
	case a.pre == "":
		return 1
	case b.pre == "":
		return -1
	}
	return strings.Compare(a.pre, b.pre)
}

func fnCompareVersions(a []any) (any, error) {
	v, err := parseVersion(asStr(a[0]))
	if err != nil {
		return nil, err
	}
	for _, c := range a[1:] {
		for _, part := range strings.Split(asStr(c), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			op := ""
			for _, o := range []string{">=", "<=", "!=", "==", ">", "<", "="} {
				if strings.HasPrefix(part, o) {
					op = o
					break
				}
			}
			rest := strings.TrimSpace(part[len(op):])
			w, err := parseVersion(rest)
			if err != nil {
				return nil, err
			}
			r := cmpVersion(v, w)
			ok := false
			switch op {
			case ">":
				ok = r > 0
			case ">=":
				ok = r >= 0
			case "<":
				ok = r < 0
			case "<=":
				ok = r <= 0
			case "!=":
				ok = r != 0
			default:
				ok = r == 0
			}
			if !ok {
				return false, nil
			}
		}
	}
	return true, nil
}
