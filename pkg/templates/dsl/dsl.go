// Package dsl is the Vigil template expression language: lexer, parser and
// evaluator for matcher/extractor expressions such as
// `status_code == 200 && contains(body, "admin")`. OZ-004
package dsl

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Error is a positioned DSL error (Pos is a 0-based byte offset into the source).
type Error struct {
	Src  string
	Pos  int
	Line int
	Col  int
	Msg  string
}

func (e *Error) Error() string {
	return fmt.Sprintf("dsl: %d:%d: %s", e.Line, e.Col, e.Msg)
}

func errAt(src string, pos int, format string, a ...any) *Error {
	if pos < 0 {
		pos = 0
	}
	if pos > len(src) {
		pos = len(src)
	}
	line, col := 1, 1
	for i := 0; i < pos; i++ {
		if src[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return &Error{Src: src, Pos: pos, Line: line, Col: col, Msg: fmt.Sprintf(format, a...)}
}

// ---------- lexer ----------

type tokKind int

const (
	tEOF tokKind = iota
	tNum
	tStr
	tIdent
	tOp
)

type token struct {
	kind tokKind
	text string
	num  float64
	pos  int
}

func lex(src string) ([]token, error) {
	var toks []token
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c >= '0' && c <= '9':
			start := i
			if c == '0' && i+1 < len(src) && (src[i+1] == 'x' || src[i+1] == 'X') {
				i += 2
				for i < len(src) && isHex(src[i]) {
					i++
				}
				n, err := strconv.ParseUint(src[start+2:i], 16, 64)
				if err != nil {
					return nil, errAt(src, start, "invalid hex number %q", src[start:i])
				}
				toks = append(toks, token{kind: tNum, num: float64(n), text: src[start:i], pos: start})
				continue
			}
			for i < len(src) && src[i] >= '0' && src[i] <= '9' {
				i++
			}
			if i < len(src) && src[i] == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
				i++
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
			}
			n, err := strconv.ParseFloat(src[start:i], 64)
			if err != nil {
				return nil, errAt(src, start, "invalid number %q", src[start:i])
			}
			if i < len(src) && isIdentStart(src[i]) {
				return nil, errAt(src, i, "unexpected %q after number", string(src[i]))
			}
			toks = append(toks, token{kind: tNum, num: n, text: src[start:i], pos: start})
		case isIdentStart(c):
			start := i
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			toks = append(toks, token{kind: tIdent, text: src[start:i], pos: start})
		case c == '"' || c == '\'' || c == '`':
			start := i
			s, n, err := lexString(src, i)
			if err != nil {
				return nil, err
			}
			i = n
			toks = append(toks, token{kind: tStr, text: s, pos: start})
		case c == '{' && i+1 < len(src) && src[i+1] == '{':
			end := strings.Index(src[i:], "}}")
			if end < 0 {
				return nil, errAt(src, i, "unterminated {{ variable")
			}
			name := strings.TrimSpace(src[i+2 : i+end])
			if name == "" || !validIdent(name) {
				return nil, errAt(src, i, "invalid variable reference %q", src[i:i+end+2])
			}
			toks = append(toks, token{kind: tIdent, text: name, pos: i})
			i += end + 2
		default:
			two := ""
			if i+1 < len(src) {
				two = src[i : i+2]
			}
			switch two {
			case "&&", "||", "==", "!=", "<=", ">=":
				toks = append(toks, token{kind: tOp, text: two, pos: i})
				i += 2
				continue
			}
			switch c {
			case '!', '<', '>', '+', '-', '*', '/', '%', '(', ')', ',':
				toks = append(toks, token{kind: tOp, text: string(c), pos: i})
				i++
			case '=':
				return nil, errAt(src, i, "unexpected '=' (use '==')")
			case '&', '|':
				return nil, errAt(src, i, "unexpected %q (use %q)", string(c), string(c)+string(c))
			default:
				return nil, errAt(src, i, "unexpected character %q", string(c))
			}
		}
	}
	toks = append(toks, token{kind: tEOF, pos: len(src)})
	return toks, nil
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }
func validIdent(s string) bool {
	if s == "" || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentPart(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

func lexString(src string, i int) (string, int, error) {
	q := src[i]
	start := i
	i++
	if q == '`' {
		end := strings.IndexByte(src[i:], '`')
		if end < 0 {
			return "", 0, errAt(src, start, "unterminated string")
		}
		return src[i : i+end], i + end + 1, nil
	}
	var b strings.Builder
	for i < len(src) {
		c := src[i]
		if c == q {
			return b.String(), i + 1, nil
		}
		if c == '\\' {
			i++
			if i >= len(src) {
				break
			}
			switch e := src[i]; e {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			case '\\', '"', '\'':
				b.WriteByte(e)
			case 'x':
				if i+2 < len(src) && isHex(src[i+1]) && isHex(src[i+2]) {
					n, _ := strconv.ParseUint(src[i+1:i+3], 16, 8)
					b.WriteByte(byte(n))
					i += 2
				} else {
					return "", 0, errAt(src, i-1, "invalid \\x escape")
				}
			default:
				// keep unknown escapes verbatim (regex friendliness: \d, \.)
				b.WriteByte('\\')
				b.WriteByte(e)
			}
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}
	return "", 0, errAt(src, start, "unterminated string")
}

// ---------- AST / parser ----------

type node func(vars map[string]any) (any, error)

// Expr is a compiled expression.
type Expr struct {
	src  string
	root node
	vars []string
}

// Source returns the original expression text.
func (e *Expr) Source() string { return e.src }

// Vars returns the (sorted, unique) identifiers the expression references.
func (e *Expr) Vars() []string { return e.vars }

type parser struct {
	src   string
	toks  []token
	i     int
	depth int
	vars  map[string]struct{}
}

const maxDepth = 200

// Parse compiles src. Errors are *Error with position information.
func Parse(src string) (*Expr, error) {
	if strings.TrimSpace(src) == "" {
		return nil, errAt(src, 0, "empty expression")
	}
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{src: src, toks: toks, vars: map[string]struct{}{}}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tEOF {
		return nil, errAt(src, t.pos, "unexpected %s", describe(t))
	}
	e := &Expr{src: src, root: n}
	for v := range p.vars {
		e.vars = append(e.vars, v)
	}
	sort.Strings(e.vars)
	return e, nil
}

func describe(t token) string {
	switch t.kind {
	case tEOF:
		return "end of expression"
	case tStr:
		return fmt.Sprintf("string %q", t.text)
	}
	return fmt.Sprintf("%q", t.text)
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token { t := p.toks[p.i]; p.i++; return t }
func (p *parser) isOp(s string) bool {
	t := p.peek()
	return t.kind == tOp && t.text == s
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > maxDepth {
		return errAt(p.src, p.peek().pos, "expression nested too deeply")
	}
	return nil
}

func (p *parser) parseOr() (node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.isOp("||") {
		op := p.next()
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l = logic(p.src, op.pos, false, l, r)
	}
	return l, nil
}

func (p *parser) parseAnd() (node, error) {
	l, err := p.parseEq()
	if err != nil {
		return nil, err
	}
	for p.isOp("&&") {
		op := p.next()
		r, err := p.parseEq()
		if err != nil {
			return nil, err
		}
		l = logic(p.src, op.pos, true, l, r)
	}
	return l, nil
}

func logic(src string, pos int, and bool, l, r node) node {
	name := "||"
	if and {
		name = "&&"
	}
	return func(v map[string]any) (any, error) {
		a, err := l(v)
		if err != nil {
			return nil, err
		}
		ab, ok := a.(bool)
		if !ok {
			return nil, errAt(src, pos, "left operand of %s must be bool, got %s", name, typeName(a))
		}
		if and && !ab {
			return false, nil
		}
		if !and && ab {
			return true, nil
		}
		b, err := r(v)
		if err != nil {
			return nil, err
		}
		bb, ok := b.(bool)
		if !ok {
			return nil, errAt(src, pos, "right operand of %s must be bool, got %s", name, typeName(b))
		}
		return bb, nil
	}
}

func (p *parser) parseEq() (node, error) {
	l, err := p.parseRel()
	if err != nil {
		return nil, err
	}
	for p.isOp("==") || p.isOp("!=") {
		op := p.next()
		r, err := p.parseRel()
		if err != nil {
			return nil, err
		}
		la, rb, neg := l, r, op.text == "!="
		l = func(v map[string]any) (any, error) {
			a, err := la(v)
			if err != nil {
				return nil, err
			}
			b, err := rb(v)
			if err != nil {
				return nil, err
			}
			return looseEqual(a, b) != neg, nil
		}
	}
	return l, nil
}

func (p *parser) parseRel() (node, error) {
	l, err := p.parseAdd()
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		isContains := t.kind == tIdent && t.text == "contains"
		if !(t.kind == tOp && (t.text == "<" || t.text == "<=" || t.text == ">" || t.text == ">=")) && !isContains {
			return l, nil
		}
		p.next()
		r, err := p.parseAdd()
		if err != nil {
			return nil, err
		}
		a0, b0, op, pos, src := l, r, t.text, t.pos, p.src
		l = func(v map[string]any) (any, error) {
			a, err := a0(v)
			if err != nil {
				return nil, err
			}
			b, err := b0(v)
			if err != nil {
				return nil, err
			}
			if op == "contains" {
				return fnContains([]any{a, b})
			}
			c, ok := compare(a, b)
			if !ok {
				return nil, errAt(src, pos, "cannot compare %s with %s using %s", typeName(a), typeName(b), op)
			}
			switch op {
			case "<":
				return c < 0, nil
			case "<=":
				return c <= 0, nil
			case ">":
				return c > 0, nil
			}
			return c >= 0, nil
		}
	}
}

func (p *parser) parseAdd() (node, error) {
	l, err := p.parseMul()
	if err != nil {
		return nil, err
	}
	for p.isOp("+") || p.isOp("-") {
		op := p.next()
		r, err := p.parseMul()
		if err != nil {
			return nil, err
		}
		l = arith(p.src, op, l, r)
	}
	return l, nil
}

func (p *parser) parseMul() (node, error) {
	l, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.isOp("*") || p.isOp("/") || p.isOp("%") {
		op := p.next()
		r, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		l = arith(p.src, op, l, r)
	}
	return l, nil
}

func arith(src string, op token, l, r node) node {
	return func(v map[string]any) (any, error) {
		a, err := l(v)
		if err != nil {
			return nil, err
		}
		b, err := r(v)
		if err != nil {
			return nil, err
		}
		if op.text == "+" {
			_, as := a.(string)
			_, bs := b.(string)
			if as || bs {
				return Format(a) + Format(b), nil
			}
		}
		x, ok1 := a.(float64)
		y, ok2 := b.(float64)
		if !ok1 || !ok2 {
			return nil, errAt(src, op.pos, "operator %s needs numbers, got %s and %s", op.text, typeName(a), typeName(b))
		}
		switch op.text {
		case "+":
			return x + y, nil
		case "-":
			return x - y, nil
		case "*":
			return x * y, nil
		case "/":
			if y == 0 {
				return nil, errAt(src, op.pos, "division by zero")
			}
			return x / y, nil
		}
		if y == 0 {
			return nil, errAt(src, op.pos, "modulo by zero")
		}
		return math.Mod(x, y), nil
	}
}

func (p *parser) parseUnary() (node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if p.isOp("!") || p.isOp("-") {
		op := p.next()
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		src := p.src
		return func(v map[string]any) (any, error) {
			a, err := x(v)
			if err != nil {
				return nil, err
			}
			if op.text == "!" {
				b, ok := a.(bool)
				if !ok {
					return nil, errAt(src, op.pos, "operator ! needs bool, got %s", typeName(a))
				}
				return !b, nil
			}
			f, ok := a.(float64)
			if !ok {
				return nil, errAt(src, op.pos, "unary - needs number, got %s", typeName(a))
			}
			return -f, nil
		}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	t := p.next()
	switch t.kind {
	case tNum:
		n := t.num
		return func(map[string]any) (any, error) { return n, nil }, nil
	case tStr:
		s := t.text
		return func(map[string]any) (any, error) { return s, nil }, nil
	case tIdent:
		if t.text == "true" || t.text == "false" {
			b := t.text == "true"
			return func(map[string]any) (any, error) { return b, nil }, nil
		}
		if p.isOp("(") {
			return p.parseCall(t)
		}
		name, pos, src := t.text, t.pos, p.src
		p.vars[name] = struct{}{}
		return func(v map[string]any) (any, error) {
			x, ok := v[name]
			if !ok {
				return nil, errAt(src, pos, "undefined variable %q", name)
			}
			return Normalize(x), nil
		}, nil
	case tOp:
		if t.text == "(" {
			n, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			if !p.isOp(")") {
				return nil, errAt(p.src, p.peek().pos, "expected ')', found %s", describe(p.peek()))
			}
			p.next()
			return n, nil
		}
	}
	return nil, errAt(p.src, t.pos, "unexpected %s", describe(t))
}

func (p *parser) parseCall(name token) (node, error) {
	f, ok := funcs[name.text]
	if !ok {
		return nil, errAt(p.src, name.pos, "unknown function %q", name.text)
	}
	p.next() // (
	var args []node
	if !p.isOp(")") {
		for {
			a, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			args = append(args, a)
			if p.isOp(",") {
				p.next()
				continue
			}
			break
		}
	}
	if !p.isOp(")") {
		return nil, errAt(p.src, p.peek().pos, "expected ')' or ',', found %s", describe(p.peek()))
	}
	p.next()
	if len(args) < f.min || (f.max >= 0 && len(args) > f.max) {
		want := fmt.Sprintf("%d", f.min)
		switch {
		case f.max < 0:
			want = fmt.Sprintf("at least %d", f.min)
		case f.max != f.min:
			want = fmt.Sprintf("%d-%d", f.min, f.max)
		}
		return nil, errAt(p.src, name.pos, "%s() takes %s argument(s), got %d", name.text, want, len(args))
	}
	src, pos, fname := p.src, name.pos, name.text
	return func(v map[string]any) (any, error) {
		vals := make([]any, len(args))
		for i, a := range args {
			x, err := a(v)
			if err != nil {
				return nil, err
			}
			vals[i] = x
		}
		r, err := f.fn(vals)
		if err != nil {
			return nil, errAt(src, pos, "%s(): %v", fname, err)
		}
		return r, nil
	}, nil
}

// ---------- evaluation API ----------

// Eval evaluates the expression with vars (ints, durations, etc. are normalized).
func (e *Expr) Eval(vars map[string]any) (any, error) { return e.root(vars) }

// EvalBool evaluates and requires a boolean result.
func (e *Expr) EvalBool(vars map[string]any) (bool, error) {
	v, err := e.root(vars)
	if err != nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, errAt(e.src, 0, "expression result must be bool, got %s", typeName(v))
	}
	return b, nil
}

// Eval parses and evaluates src in one step.
func Eval(src string, vars map[string]any) (any, error) {
	e, err := Parse(src)
	if err != nil {
		return nil, err
	}
	return e.Eval(vars)
}

var cache sync.Map // string -> *Expr

// ParseCached is Parse with a process-wide cache (successful parses only).
func ParseCached(src string) (*Expr, error) {
	if v, ok := cache.Load(src); ok {
		return v.(*Expr), nil
	}
	e, err := Parse(src)
	if err != nil {
		return nil, err
	}
	cache.Store(src, e)
	return e, nil
}

// Normalize converts Go values to the DSL value set: float64, string, bool, []string.
func Normalize(v any) any {
	switch x := v.(type) {
	case nil:
		return ""
	case float64, string, bool, []string:
		return x
	case int:
		return float64(x)
	case int8:
		return float64(x)
	case int16:
		return float64(x)
	case int32:
		return float64(x)
	case int64:
		return float64(x)
	case uint:
		return float64(x)
	case uint8:
		return float64(x)
	case uint16:
		return float64(x)
	case uint32:
		return float64(x)
	case uint64:
		return float64(x)
	case float32:
		return float64(x)
	case []byte:
		return string(x)
	case time.Duration:
		return x.Seconds()
	case []any:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = Format(Normalize(e))
		}
		return out
	}
	return fmt.Sprint(v)
}

// Format renders a DSL value as text (integral floats without a decimal point).
func Format(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case []string:
		return strings.Join(x, ",")
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func typeName(v any) string {
	switch v.(type) {
	case float64:
		return "number"
	case string:
		return "string"
	case bool:
		return "bool"
	case []string:
		return "list"
	}
	return fmt.Sprintf("%T", v)
}

func looseEqual(a, b any) bool {
	switch x := a.(type) {
	case float64:
		switch y := b.(type) {
		case float64:
			return x == y
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(y), 64); err == nil {
				return x == f
			}
			return Format(x) == y
		}
	case string:
		switch y := b.(type) {
		case string:
			return x == y
		case float64:
			return looseEqual(b, a)
		}
	case bool:
		if y, ok := b.(bool); ok {
			return x == y
		}
		return false
	case []string:
		if y, ok := b.([]string); ok {
			if len(x) != len(y) {
				return false
			}
			for i := range x {
				if x[i] != y[i] {
					return false
				}
			}
			return true
		}
	}
	return false
}

// compare returns -1/0/1 for numbers (or numeric strings) and strings.
func compare(a, b any) (int, bool) {
	if x, ok := toNum(a); ok {
		if y, ok := toNum(b); ok {
			switch {
			case x < y:
				return -1, true
			case x > y:
				return 1, true
			}
			return 0, true
		}
	}
	xs, ok1 := a.(string)
	ys, ok2 := b.(string)
	if ok1 && ok2 {
		return strings.Compare(xs, ys), true
	}
	return 0, false
}

func toNum(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

var reCache sync.Map

func compileRegex(p string) (*regexp.Regexp, error) {
	if v, ok := reCache.Load(p); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	reCache.Store(p, re)
	return re, nil
}
