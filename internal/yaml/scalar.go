// OZ-001 — skaler çözümleme, tırnak işlemleri ve flow ([a], {a: b}) ayrıştırıcı.
package yaml

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var numRe = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)

// resolve, tırnaksız (plain) bir skalerin tipini belirler.
func resolve(s string) any {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return nil
	case "true", "True", "TRUE":
		return true
	case "false", "False", "FALSE":
		return false
	case ".inf", ".Inf", ".INF", "+.inf":
		return math.Inf(1)
	case "-.inf", "-.Inf", "-.INF":
		return math.Inf(-1)
	case ".nan", ".NaN", ".NAN":
		return math.NaN()
	}
	c := s[0]
	if !(c == '-' || c == '+' || c == '.' || (c >= '0' && c <= '9')) {
		return s
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0o") {
		base := 16
		if s[1] == 'o' {
			base = 8
		}
		if n, err := strconv.ParseInt(s[2:], base, 64); err == nil {
			return int(n)
		}
		return s
	}
	if !numRe.MatchString(s) {
		return s
	}
	digits := strings.TrimLeft(s, "+-")
	// "007", "01234" gibi baştaki sıfırlı değerler kimlik/posta kodu olabilir: string kalır.
	if len(digits) > 1 && digits[0] == '0' && digits[1] >= '0' && digits[1] <= '9' {
		return s
	}
	if !strings.ContainsAny(s, ".eE") {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return int(n)
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return s
}

func prevNonSpace(s string, i int) byte {
	for j := i - 1; j >= 0; j-- {
		if s[j] != ' ' && s[j] != '\t' {
			return s[j]
		}
	}
	return 0
}

// quoteStart: i konumundaki tırnak bir skaler başlatır mı (kelime ortasındaki kesme işareti değil).
func quoteStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	switch s[i-1] {
	case ' ', '\t', '[', '{', ',', ':':
	default:
		return false
	}
	switch prevNonSpace(s, i) {
	case 0, ':', '-', '[', '{', ',':
		return true
	}
	return false
}

// stripComment satır sonu yorumunu (tırnak dışı " #") atar ve sağ boşluğu kırpar.
func stripComment(s string) string {
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inD:
			if c == '\\' {
				i++
			} else if c == '"' {
				inD = false
			}
		case inS:
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inS = false
				}
			}
		case c == '"' && quoteStart(s, i):
			inD = true
		case c == '\'' && quoteStart(s, i):
			inS = true
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return strings.TrimRight(s[:i], " \t")
		}
	}
	return strings.TrimRight(s, " \t")
}

// quoteEnd, s[0]'daki tırnağın kapanışından sonraki indeksi döner; kapanmamışsa -1.
func quoteEnd(s string) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '\\':
			i++
		case s[i] == q:
			if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return i + 1
		}
	}
	return -1
}

// findKeyColon, satırın "anahtar: değer" biçiminde olup olmadığını söyler; iki nokta indeksini döner, yoksa -1.
func findKeyColon(text string) int {
	if text == "" {
		return -1
	}
	c := text[0]
	if c == '"' || c == '\'' {
		end := quoteEnd(text)
		if end < 0 {
			return -1
		}
		j := end
		for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
			j++
		}
		if j < len(text) && text[j] == ':' && (j+1 == len(text) || text[j+1] == ' ' || text[j+1] == '\t') {
			return j
		}
		return -1
	}
	if c == '[' || c == '{' || c == '|' || c == '>' || c == '#' {
		return -1
	}
	for i := 0; i < len(text); i++ {
		if text[i] == ':' && (i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t') {
			if i == 0 {
				return -1
			}
			return i
		}
	}
	return -1
}

// fold, çok satırlı tırnaklı skalerin satır katlamasını yapar.
func fold(inner string) string {
	if !strings.Contains(inner, "\n") {
		return inner
	}
	parts := strings.Split(inner, "\n")
	out := strings.TrimRight(parts[0], " \t")
	blanks := 0
	for i := 1; i < len(parts); i++ {
		var t string
		if i == len(parts)-1 {
			t = strings.TrimLeft(parts[i], " \t")
		} else {
			t = strings.TrimSpace(parts[i])
		}
		if t == "" && i != len(parts)-1 {
			blanks++
			continue
		}
		if blanks > 0 {
			out += strings.Repeat("\n", blanks)
		} else {
			out += " "
		}
		blanks = 0
		out += t
	}
	return out
}

// unescapeDQ çift tırnaklı skalerdeki kaçışları çözer.
func unescapeDQ(s string) (string, string) {
	if !strings.Contains(s, "\\") {
		return s, ""
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", "dangling backslash in double-quoted string"
		}
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't', '\t':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case '/':
			b.WriteByte('/')
		case '0':
			b.WriteByte(0)
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'e':
			b.WriteByte(27)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		case ' ':
			b.WriteByte(' ')
		case '_':
			b.WriteString("\u00a0")
		case 'N':
			b.WriteString("\u0085")
		case 'L':
			b.WriteString("\u2028")
		case 'P':
			b.WriteString("\u2029")
		case 'x', 'u', 'U':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i]]
			if i+1+n > len(s) {
				return "", "invalid unicode escape in double-quoted string"
			}
			code, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32)
			if err != nil || !utf8.ValidRune(rune(code)) {
				return "", "invalid unicode escape in double-quoted string"
			}
			b.WriteRune(rune(code))
			i += n
		default:
			return "", "unknown escape character \\" + string(s[i])
		}
	}
	return b.String(), ""
}

// ---- flow ayrıştırıcı ----

type flowParser struct {
	s       string
	i       int
	line    int
	depth   int
	lastRaw string
	scalar  bool
}

func (f *flowParser) fail(msg string) {
	panic(&Error{Line: f.line, Msg: msg})
}

func (f *flowParser) ws() {
	for f.i < len(f.s) && (f.s[f.i] == ' ' || f.s[f.i] == '\t' || f.s[f.i] == '\n') {
		f.i++
	}
}

func (f *flowParser) value() any {
	f.ws()
	if f.i >= len(f.s) {
		f.fail("unexpected end of flow collection")
	}
	f.scalar = false
	switch f.s[f.i] {
	case '[':
		return f.seq()
	case '{':
		return f.mapping()
	case '"', '\'':
		str := f.quoted()
		f.lastRaw, f.scalar = str, true
		return str
	}
	raw := f.plain(false)
	if raw == "" {
		f.fail("empty value in flow collection")
	}
	f.lastRaw, f.scalar = raw, true
	return resolve(raw)
}

func (f *flowParser) quoted() string {
	end := quoteEnd(f.s[f.i:])
	if end < 0 {
		f.fail("unterminated quoted string in flow collection")
	}
	tok := f.s[f.i : f.i+end]
	f.i += end
	inner := fold(tok[1 : len(tok)-1])
	if tok[0] == '\'' {
		return strings.ReplaceAll(inner, "''", "'")
	}
	v, msg := unescapeDQ(inner)
	if msg != "" {
		f.fail(msg)
	}
	return v
}

// plain flow içindeki tırnaksız skaleri okur. key=true iken ':' ayırıcıdır.
func (f *flowParser) plain(key bool) string {
	start := f.i
	for f.i < len(f.s) {
		c := f.s[f.i]
		if c == ',' || c == ']' || c == '}' || c == '[' || c == '{' {
			break
		}
		if c == ':' && (f.i+1 >= len(f.s) || strings.IndexByte(" \t\n,]}", f.s[f.i+1]) >= 0) {
			break
		}
		f.i++
	}
	return strings.TrimSpace(f.s[start:f.i])
}

func (f *flowParser) enter() {
	f.depth++
	if f.depth > maxDepth {
		f.fail("exceeded max depth")
	}
}

func (f *flowParser) seq() any {
	f.enter()
	defer func() { f.depth-- }()
	f.i++ // [
	out := []any{}
	for {
		f.ws()
		if f.i >= len(f.s) {
			f.fail("unterminated flow sequence")
		}
		if f.s[f.i] == ']' {
			f.i++
			return out
		}
		v := f.value()
		f.ws()
		if f.i < len(f.s) && f.s[f.i] == ':' && f.scalar {
			// [a: b] tek çiftli map
			key := f.lastRaw
			f.i++
			f.ws()
			var val any
			if f.i < len(f.s) && f.s[f.i] != ',' && f.s[f.i] != ']' {
				val = f.value()
			}
			v = map[string]any{key: val}
			f.ws()
		}
		out = append(out, v)
		if f.i >= len(f.s) {
			f.fail("unterminated flow sequence")
		}
		switch f.s[f.i] {
		case ',':
			f.i++
		case ']':
		default:
			f.fail("expected ',' or ']' in flow sequence")
		}
	}
}

func (f *flowParser) mapping() any {
	f.enter()
	defer func() { f.depth-- }()
	f.i++ // {
	out := map[string]any{}
	for {
		f.ws()
		if f.i >= len(f.s) {
			f.fail("unterminated flow mapping")
		}
		if f.s[f.i] == '}' {
			f.i++
			return out
		}
		var key string
		if f.s[f.i] == '"' || f.s[f.i] == '\'' {
			key = f.quoted()
		} else {
			if f.s[f.i] == '[' || f.s[f.i] == '{' {
				f.fail("complex keys are not supported in flow mapping")
			}
			key = f.plain(true)
		}
		if key == "" && !(f.i < len(f.s) && f.s[f.i] == ':') {
			f.fail("empty key in flow mapping")
		}
		f.ws()
		var val any
		if f.i < len(f.s) && f.s[f.i] == ':' {
			f.i++
			f.ws()
			if f.i < len(f.s) && f.s[f.i] != ',' && f.s[f.i] != '}' {
				val = f.value()
			}
		}
		out[key] = val
		f.ws()
		if f.i >= len(f.s) {
			f.fail("unterminated flow mapping")
		}
		switch f.s[f.i] {
		case ',':
			f.i++
		case '}':
		default:
			f.fail("expected ',' or '}' in flow mapping")
		}
	}
}

// flowDone, flow koleksiyonunun parantezlerinin dengelenip dengelenmediğini söyler.
func flowDone(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c == '"' || c == '\'') && quoteStart(s, i):
			e := quoteEnd(s[i:])
			if e < 0 {
				return false
			}
			i += e - 1
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
			if depth <= 0 {
				return true
			}
		}
	}
	return false
}
