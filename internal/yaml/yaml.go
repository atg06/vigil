// OZ-001 — YAML alt küme ayrıştırıcı (yalnız stdlib).
//
// Desteklenen: girintili map/liste, liste içinde map, | ve > blok skalerler
// (|-, |+, >-, >+, girinti rakamı), flow [..] ve {..} (iç içe, çok satırlı),
// tek/çift tırnak, yorumlar, "---" belge başlangıcı, çok satırlı plain/tırnaklı skalerler.
// Desteklenmeyen: çapa/takma ad (&a, *a), etiketler (!!str), "?" karmaşık anahtarlar, çoklu belge.
package yaml

import (
	"fmt"
	"strings"
)

const maxDepth = 200

// Error, satır numaralı ayrıştırma hatasıdır: "yaml: line N: ...".
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("yaml: line %d: %s", e.Line, e.Msg) }

type line struct {
	no      int
	indent  int
	text    string // baştaki boşluksuz, sağ boşluğu kırpılmış
	raw     string // ham satır (\r atılmış)
	blank   bool
	comment bool
	tab     bool // girintide tab var
}

type parser struct {
	lines []line
	pos   int
	depth int
}

func (p *parser) fail(no int, format string, a ...any) {
	panic(&Error{Line: no, Msg: fmt.Sprintf(format, a...)})
}

func splitLines(data []byte) []line {
	s := strings.TrimPrefix(string(data), "\ufeff")
	raws := strings.Split(s, "\n")
	out := make([]line, 0, len(raws))
	for i, r := range raws {
		r = strings.TrimSuffix(r, "\r")
		l := line{no: i + 1, raw: r}
		n := 0
		for n < len(r) && r[n] == ' ' {
			n++
		}
		l.indent = n
		rest := r[n:]
		t := strings.TrimRight(rest, " \t")
		switch {
		case t == "":
			l.blank = true
		default:
			if t[0] == '\t' {
				l.tab = true
				t = strings.TrimLeft(t, " \t")
			}
			l.text = t
			l.comment = t != "" && t[0] == '#'
		}
		out = append(out, l)
	}
	return out
}

// prepare: yönerge satırları, açılış "---" ve belge sonu ("---", "...") işlemleri.
func prepare(lines []line) []line {
	i := 0
	for i < len(lines) {
		l := lines[i]
		if l.blank || l.comment || (l.indent == 0 && strings.HasPrefix(l.text, "%")) {
			i++
			continue
		}
		break
	}
	if i < len(lines) {
		l := lines[i]
		if l.indent == 0 && (l.text == "---" || strings.HasPrefix(l.text, "--- ") && stripComment(l.text[4:]) == "") {
			lines = lines[i+1:]
		}
	}
	for j, l := range lines {
		if l.indent == 0 && !l.blank && (l.text == "..." || l.text == "---" || strings.HasPrefix(l.text, "--- ")) {
			return lines[:j]
		}
	}
	return lines
}

// Unmarshal, YAML metnini map[string]any, []any, string, int, float64, bool veya nil'e çevirir.
func Unmarshal(data []byte) (v any, err error) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(*Error); ok {
				v, err = nil, e
				return
			}
			panic(r)
		}
	}()
	p := &parser{lines: prepare(splitLines(data))}
	if p.nextSig() == nil {
		return nil, nil
	}
	v = p.parseBlock()
	if l := p.nextSig(); l != nil {
		if l.indent > 0 {
			p.fail(l.no, "bad indentation")
		}
		p.fail(l.no, "did not find expected key or end of document")
	}
	return v, nil
}

func (p *parser) nextSig() *line {
	for p.pos < len(p.lines) {
		l := &p.lines[p.pos]
		if l.blank || l.comment {
			p.pos++
			continue
		}
		if l.tab {
			p.fail(l.no, "found a tab character in indentation (use spaces)")
		}
		return l
	}
	return nil
}

func isSeqItem(t string) bool {
	return t == "-" || strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "-\t")
}

func (p *parser) enter(no int) {
	p.depth++
	if p.depth > maxDepth {
		p.fail(no, "exceeded max nesting depth")
	}
}

func (p *parser) parseBlock() any {
	l := p.nextSig()
	p.enter(l.no)
	defer func() { p.depth-- }()
	text := stripComment(l.text)
	if isSeqItem(text) {
		return p.parseSeq(l.indent)
	}
	if findKeyColon(text) >= 0 {
		return p.parseMap(l.indent)
	}
	return p.parseNode(text, l.indent-1)
}

func (p *parser) parseSeq(ind int) any {
	out := []any{}
	for {
		l := p.nextSig()
		if l == nil || l.indent < ind {
			return out
		}
		if l.indent > ind {
			p.fail(l.no, "bad indentation of a sequence entry")
		}
		text := stripComment(l.text)
		if !isSeqItem(text) {
			return out
		}
		after := text[1:]
		rest := strings.TrimLeft(after, " \t")
		off := 1 + len(after) - len(rest)
		switch {
		case rest == "":
			p.pos++
			nl := p.nextSig()
			if nl != nil && nl.indent > ind {
				out = append(out, p.parseBlock())
			} else {
				out = append(out, nil)
			}
		case isSeqItem(rest) || findKeyColon(rest) >= 0:
			l.indent = ind + off
			l.text = rest
			out = append(out, p.parseBlock())
		default:
			out = append(out, p.parseNode(rest, ind))
		}
	}
}

func (p *parser) parseMap(ind int) any {
	out := map[string]any{}
	for {
		l := p.nextSig()
		if l == nil || l.indent < ind {
			return out
		}
		if l.indent > ind {
			p.fail(l.no, "bad indentation of a mapping entry")
		}
		text := stripComment(l.text)
		ci := findKeyColon(text)
		if ci < 0 {
			if isSeqItem(text) {
				p.fail(l.no, "block sequence entries are not allowed in this context")
			}
			p.fail(l.no, "could not find expected ':'")
		}
		key := p.keyText(strings.TrimSpace(text[:ci]), l.no)
		rest := strings.TrimSpace(text[ci+1:])
		var val any
		if rest == "" {
			p.pos++
			nl := p.nextSig()
			switch {
			case nl != nil && nl.indent > ind:
				val = p.parseBlock()
			case nl != nil && nl.indent == ind && isSeqItem(stripComment(nl.text)):
				p.enter(nl.no)
				val = p.parseSeq(ind)
				p.depth--
			}
		} else {
			val = p.parseNode(rest, ind)
		}
		out[key] = val
	}
}

func (p *parser) keyText(k string, no int) string {
	if k != "" && (k[0] == '"' || k[0] == '\'') {
		inner := k[1 : len(k)-1]
		if k[0] == '\'' {
			return strings.ReplaceAll(inner, "''", "'")
		}
		v, msg := unescapeDQ(inner)
		if msg != "" {
			p.fail(no, "%s", msg)
		}
		return v
	}
	return k
}

// parseNode: şu anki satırdaki (p.pos) değer metnini ayrıştırır ve satır(lar)ı tüketir.
// parent: bu değerin sahibi düğümün girintisi; devam satırları bundan fazla girintili olmalı.
func (p *parser) parseNode(text string, parent int) any {
	l := p.lines[p.pos]
	p.pos++
	hadComment := stripComment(l.text) != l.text
	switch text[0] {
	case '|', '>':
		return p.blockScalar(text, parent, l.no)
	case '[', '{':
		buf := text
		for !flowDone(buf) {
			if p.pos >= len(p.lines) {
				p.fail(l.no, "unterminated flow collection")
			}
			nl := p.lines[p.pos]
			p.pos++
			if nl.blank || nl.comment {
				continue
			}
			buf += " " + stripComment(nl.text)
		}
		fp := &flowParser{s: buf, line: l.no}
		v := fp.value()
		fp.ws()
		if fp.i < len(fp.s) {
			p.fail(l.no, "unexpected content after flow collection")
		}
		return v
	case '"', '\'':
		val, rest := p.quoted(text, l.no)
		if stripComment(strings.TrimSpace(rest)) != "" {
			p.fail(l.no, "unexpected content after quoted scalar")
		}
		return val
	}
	// plain skaler (+ çok satırlı devam)
	s := text
	if !hadComment {
		blanks := 0
		j := p.pos
		last := p.pos
		for j < len(p.lines) {
			nl := p.lines[j]
			if nl.blank {
				blanks++
				j++
				continue
			}
			if nl.comment || nl.indent <= parent {
				break
			}
			if nl.tab {
				p.fail(nl.no, "found a tab character in indentation (use spaces)")
			}
			ct := stripComment(nl.text)
			if findKeyColon(ct) >= 0 {
				p.fail(nl.no, "mapping values are not allowed in this context")
			}
			if blanks > 0 {
				s += strings.Repeat("\n", blanks)
			} else {
				s += " "
			}
			s += ct
			blanks = 0
			j++
			last = j
			if ct != nl.text {
				break
			}
		}
		p.pos = last
	}
	return resolve(s)
}

// quoted, tırnakla başlayan skaleri (gerekirse sonraki satırlarla) okur; kapanıştan sonraki kalanı da döner.
func (p *parser) quoted(text string, no int) (string, string) {
	buf := text
	for {
		end := quoteEnd(buf)
		if end >= 0 {
			inner := fold(buf[1 : end-1])
			rest := buf[end:]
			if buf[0] == '\'' {
				return strings.ReplaceAll(inner, "''", "'"), rest
			}
			v, msg := unescapeDQ(inner)
			if msg != "" {
				p.fail(no, "%s", msg)
			}
			return v, rest
		}
		if p.pos >= len(p.lines) {
			p.fail(no, "unterminated quoted string")
		}
		buf += "\n" + p.lines[p.pos].raw
		p.pos++
	}
}

func (p *parser) blockScalar(header string, parent, no int) any {
	style := header[0]
	chomp := byte(0)
	explicit := 0
	h := stripComment(header)
	for _, c := range []byte(h[1:]) {
		switch {
		case c == '-' || c == '+':
			chomp = c
		case c >= '1' && c <= '9':
			explicit = int(c - '0')
		default:
			p.fail(no, "invalid block scalar header %q", header)
		}
	}
	ci := -1
	if explicit > 0 {
		base := parent
		if base < 0 {
			base = 0
		}
		ci = base + explicit
	} else {
		for j := p.pos; j < len(p.lines); j++ {
			if p.lines[j].blank {
				continue
			}
			if p.lines[j].indent > parent {
				ci = p.lines[j].indent
			}
			break
		}
	}
	var content []string
	if ci >= 0 {
		for p.pos < len(p.lines) {
			l := p.lines[p.pos]
			if l.blank {
				if len(l.raw) > ci {
					content = append(content, l.raw[ci:])
				} else {
					content = append(content, "")
				}
			} else if l.indent >= ci {
				content = append(content, l.raw[ci:])
			} else {
				break
			}
			p.pos++
		}
	}
	// sondaki boş satırlar
	tb := 0
	for len(content) > 0 && strings.TrimSpace(content[len(content)-1]) == "" {
		content = content[:len(content)-1]
		tb++
	}
	if len(content) == 0 {
		if chomp == '+' {
			return strings.Repeat("\n", tb)
		}
		return ""
	}
	var s string
	if style == '|' {
		s = strings.Join(content, "\n")
	} else {
		s = foldBlock(content)
	}
	switch chomp {
	case '-':
		return s
	case '+':
		return s + "\n" + strings.Repeat("\n", tb)
	}
	return s + "\n"
}

func foldBlock(lines []string) string {
	var b strings.Builder
	blanks := 0
	first := true
	prevMore := false
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			blanks++
			continue
		}
		more := l[0] == ' ' || l[0] == '\t'
		switch {
		case first:
			b.WriteString(strings.Repeat("\n", blanks))
		case blanks > 0:
			if prevMore || more {
				b.WriteString("\n")
			}
			b.WriteString(strings.Repeat("\n", blanks))
		case prevMore || more:
			b.WriteString("\n")
		default:
			b.WriteString(" ")
		}
		b.WriteString(l)
		blanks = 0
		first = false
		prevMore = more
	}
	return b.String()
}
