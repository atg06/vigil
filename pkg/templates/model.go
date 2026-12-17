// Package templates implements the Nuclei-compatible template model, loader and
// execution engine (http, dns, tcp, ssl). OZ-004 OZ-005
package templates

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/templates/dsl"
)

// Template is one parsed template file.
type Template struct {
	ID          string            `yaml:"id"`
	Info        Info              `yaml:"info"`
	Variables   map[string]string `yaml:"variables"`
	Destructive bool              `yaml:"destructive"`

	HTTP     []HTTPRequest    `yaml:"http"`
	Requests []HTTPRequest    `yaml:"requests"` // legacy alias of http
	DNS      []DNSRequest     `yaml:"dns"`
	Network  []NetworkRequest `yaml:"network"`
	TCP      []NetworkRequest `yaml:"tcp"` // alias of network
	SSL      []SSLRequest     `yaml:"ssl"`

	// Path is the file the template was loaded from (not part of the YAML).
	Path string `yaml:"-"`

	severity core.Severity
	compiled bool
}

// Info is the template metadata block.
type Info struct {
	Name           string         `yaml:"name"`
	Author         []string       `yaml:"author"`
	Severity       string         `yaml:"severity"`
	Description    string         `yaml:"description"`
	Remediation    string         `yaml:"remediation"`
	Reference      []string       `yaml:"reference"`
	Tags           []string       `yaml:"tags"`
	Classification Classification `yaml:"classification"`
	Metadata       map[string]any `yaml:"metadata"`
}

// Classification holds CVE/CWE/CVSS references.
type Classification struct {
	CVEID       []string `yaml:"cve-id"`
	CWEID       []string `yaml:"cwe-id"`
	CVSSScore   float64  `yaml:"cvss-score"`
	CVSSMetrics string   `yaml:"cvss-metrics"`
}

// Operators are the matchers/extractors shared by every protocol block.
type Operators struct {
	MatchersCondition string      `yaml:"matchers-condition"`
	Matchers          []Matcher   `yaml:"matchers"`
	Extractors        []Extractor `yaml:"extractors"`
}

// HTTPRequest is one http block.
type HTTPRequest struct {
	ID               string              `yaml:"id"`
	Method           string              `yaml:"method"`
	Path             []string            `yaml:"path"`
	Raw              []string            `yaml:"raw"`
	Headers          map[string]string   `yaml:"headers"`
	Body             string              `yaml:"body"`
	Redirects        bool                `yaml:"redirects"`
	HostRedirects    bool                `yaml:"host-redirects"`
	MaxRedirects     int                 `yaml:"max-redirects"`
	StopAtFirstMatch bool                `yaml:"stop-at-first-match"`
	Payloads         map[string][]string `yaml:"payloads"`
	Attack           string              `yaml:"attack"`
	Unsafe           bool                `yaml:"unsafe"`
	Operators        `yaml:",inline"`
}

// DNSTypeCAA is accepted by the loader but cannot be resolved with the Go stdlib;
// the engine silently skips such blocks and `vigil validate` warns. OZ-005
const DNSTypeCAA = "CAA"

// DNSRequest is one dns block.
type DNSRequest struct {
	ID        string `yaml:"id"`
	Name      string `yaml:"name"`
	Type      string `yaml:"type"`
	Class     string `yaml:"class"`
	Operators `yaml:",inline"`
}

// NetworkInput is one step of a tcp exchange.
type NetworkInput struct {
	Data string `yaml:"data"`
	Type string `yaml:"type"` // text (default) | hex
	Read int    `yaml:"read"`
	Name string `yaml:"name"`
}

// NetworkRequest is one network/tcp block.
type NetworkRequest struct {
	ID        string         `yaml:"id"`
	Host      []string       `yaml:"host"`
	Address   []string       `yaml:"address"`
	Port      string         `yaml:"port"`
	Inputs    []NetworkInput `yaml:"inputs"`
	ReadSize  int            `yaml:"read-size"`
	Operators `yaml:",inline"`
}

// SSLRequest is one ssl block.
type SSLRequest struct {
	ID         string `yaml:"id"`
	Address    string `yaml:"address"`
	MinVersion string `yaml:"min_version"`
	MaxVersion string `yaml:"max_version"`
	Operators  `yaml:",inline"`
}

// Matcher is a Nuclei matcher.
type Matcher struct {
	Type            string   `yaml:"type"`
	Name            string   `yaml:"name"`
	Part            string   `yaml:"part"`
	Words           []string `yaml:"words"`
	Regex           []string `yaml:"regex"`
	Status          []int    `yaml:"status"`
	Size            []int    `yaml:"size"`
	DSL             []string `yaml:"dsl"`
	Binary          []string `yaml:"binary"`
	Condition       string   `yaml:"condition"`
	Negative        bool     `yaml:"negative"`
	Internal        bool     `yaml:"internal"`
	CaseInsensitive bool     `yaml:"case-insensitive"`

	res   []*regexp.Regexp
	exprs []*dsl.Expr
	bins  [][]byte
}

// Extractor is a Nuclei extractor.
type Extractor struct {
	Type     string   `yaml:"type"`
	Name     string   `yaml:"name"`
	Part     string   `yaml:"part"`
	Regex    []string `yaml:"regex"`
	Group    int      `yaml:"group"`
	KVal     []string `yaml:"kval"`
	JSON     []string `yaml:"json"`
	DSL      []string `yaml:"dsl"`
	Internal bool     `yaml:"internal"`

	res   []*regexp.Regexp
	exprs []*dsl.Expr
	paths [][]dsl.JSONStep
}

// Valid matcher/extractor types and attack modes.
var (
	MatcherTypes   = []string{"word", "regex", "status", "size", "dsl", "binary"}
	ExtractorTypes = []string{"regex", "kval", "json", "dsl"}
	AttackTypes    = []string{"batteringram", "pitchfork", "clusterbomb"}
)

// IDPattern is the required template id format.
var IDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-_]*$`)

// Severity returns the parsed severity (valid after Compile).
func (t *Template) Severity() core.Severity { return t.severity }

// Protocols lists the protocols this template uses.
func (t *Template) Protocols() []string {
	var p []string
	if len(t.HTTP) > 0 {
		p = append(p, "http")
	}
	if len(t.DNS) > 0 {
		p = append(p, "dns")
	}
	if len(t.Network) > 0 {
		p = append(p, "tcp")
	}
	if len(t.SSL) > 0 {
		p = append(p, "ssl")
	}
	return p
}

// HasTag reports whether the template carries the tag (case-insensitive).
func (t *Template) HasTag(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	for _, x := range t.Info.Tags {
		if strings.ToLower(x) == tag {
			return true
		}
	}
	return false
}

// Intrusive reports whether the template is destructive or tagged intrusive.
func (t *Template) Intrusive() bool {
	return t.Destructive || t.HasTag("intrusive") || t.HasTag("destructive")
}

func splitList(in []string) []string {
	var out []string
	for _, s := range in {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// Compile normalizes the template and compiles regexes/expressions. Idempotent.
func (t *Template) Compile() error {
	if t.compiled {
		return nil
	}
	if !IDPattern.MatchString(t.ID) {
		return fmt.Errorf("invalid template id %q", t.ID)
	}
	sev := t.Info.Severity
	if sev == "" {
		sev = "info"
	}
	s, err := core.ParseSeverity(sev)
	if err != nil {
		return fmt.Errorf("%s: invalid severity %q", t.ID, t.Info.Severity)
	}
	t.severity = s
	t.Info.Tags = splitList(t.Info.Tags)
	t.Info.Author = splitList(t.Info.Author)
	t.HTTP = append(t.HTTP, t.Requests...)
	t.Requests = nil
	t.Network = append(t.Network, t.TCP...)
	t.TCP = nil
	for i := range t.HTTP {
		r := &t.HTTP[i]
		r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
		if r.Unsafe {
			return fmt.Errorf("%s: http[%d]: unsafe requests are not supported", t.ID, i)
		}
		if len(r.Path) == 0 && len(r.Raw) == 0 {
			return fmt.Errorf("%s: http[%d]: path or raw is required", t.ID, i)
		}
		r.Attack = strings.ToLower(r.Attack)
		if r.Attack != "" && !contains(AttackTypes, r.Attack) {
			return fmt.Errorf("%s: http[%d]: invalid attack %q", t.ID, i, r.Attack)
		}
		if err := r.Operators.compile(fmt.Sprintf("%s: http[%d]", t.ID, i)); err != nil {
			return err
		}
	}
	for i := range t.DNS {
		r := &t.DNS[i]
		r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
		if r.Type == "" {
			r.Type = "A"
		}
		if !contains(DNSTypes, r.Type) && r.Type != DNSTypeCAA {
			return fmt.Errorf("%s: dns[%d]: unsupported type %q", t.ID, i, r.Type)
		}
		if r.Name == "" {
			r.Name = "{{FQDN}}"
		}
		if err := r.Operators.compile(fmt.Sprintf("%s: dns[%d]", t.ID, i)); err != nil {
			return err
		}
	}
	for i := range t.Network {
		r := &t.Network[i]
		r.Host = append(splitList(r.Host), splitList(r.Address)...)
		if len(r.Host) == 0 {
			return fmt.Errorf("%s: network[%d]: host is required", t.ID, i)
		}
		for j, in := range r.Inputs {
			if in.Type != "" && in.Type != "text" && in.Type != "hex" {
				return fmt.Errorf("%s: network[%d].inputs[%d]: invalid type %q", t.ID, i, j, in.Type)
			}
		}
		if err := r.Operators.compile(fmt.Sprintf("%s: network[%d]", t.ID, i)); err != nil {
			return err
		}
	}
	for i := range t.SSL {
		r := &t.SSL[i]
		if err := r.Operators.compile(fmt.Sprintf("%s: ssl[%d]", t.ID, i)); err != nil {
			return err
		}
	}
	if len(t.HTTP)+len(t.DNS)+len(t.Network)+len(t.SSL) == 0 {
		return fmt.Errorf("%s: template has no protocol block", t.ID)
	}
	t.compiled = true
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (o *Operators) compile(where string) error {
	o.MatchersCondition = strings.ToLower(o.MatchersCondition)
	if o.MatchersCondition != "" && o.MatchersCondition != "and" && o.MatchersCondition != "or" {
		return fmt.Errorf("%s: invalid matchers-condition %q", where, o.MatchersCondition)
	}
	for i := range o.Matchers {
		if err := o.Matchers[i].compile(); err != nil {
			return fmt.Errorf("%s: matchers[%d]: %w", where, i, err)
		}
	}
	for i := range o.Extractors {
		if err := o.Extractors[i].compile(); err != nil {
			return fmt.Errorf("%s: extractors[%d]: %w", where, i, err)
		}
	}
	return nil
}

func (m *Matcher) compile() error {
	m.Type = strings.ToLower(m.Type)
	m.Condition = strings.ToLower(m.Condition)
	m.Part = strings.ToLower(m.Part)
	if m.Condition != "" && m.Condition != "and" && m.Condition != "or" {
		return fmt.Errorf("invalid condition %q", m.Condition)
	}
	switch m.Type {
	case "word":
		if len(m.Words) == 0 {
			return fmt.Errorf("word matcher needs words")
		}
	case "regex":
		if len(m.Regex) == 0 {
			return fmt.Errorf("regex matcher needs regex")
		}
		for _, p := range m.Regex {
			if m.CaseInsensitive {
				p = "(?i)" + p
			}
			re, err := regexp.Compile(p)
			if err != nil {
				return fmt.Errorf("invalid regex %q: %v", p, err)
			}
			m.res = append(m.res, re)
		}
	case "status":
		if len(m.Status) == 0 {
			return fmt.Errorf("status matcher needs status")
		}
	case "size":
		if len(m.Size) == 0 {
			return fmt.Errorf("size matcher needs size")
		}
	case "dsl":
		if len(m.DSL) == 0 {
			return fmt.Errorf("dsl matcher needs dsl")
		}
		for _, s := range m.DSL {
			e, err := dsl.ParseCached(s)
			if err != nil {
				return err
			}
			m.exprs = append(m.exprs, e)
		}
	case "binary":
		if len(m.Binary) == 0 {
			return fmt.Errorf("binary matcher needs binary")
		}
		for _, h := range m.Binary {
			b, err := decodeHex(h)
			if err != nil {
				return fmt.Errorf("invalid hex %q: %v", h, err)
			}
			m.bins = append(m.bins, b)
		}
	default:
		return fmt.Errorf("invalid matcher type %q", m.Type)
	}
	return nil
}

func (x *Extractor) compile() error {
	x.Type = strings.ToLower(x.Type)
	x.Part = strings.ToLower(x.Part)
	switch x.Type {
	case "regex":
		if len(x.Regex) == 0 {
			return fmt.Errorf("regex extractor needs regex")
		}
		for _, p := range x.Regex {
			re, err := regexp.Compile(p)
			if err != nil {
				return fmt.Errorf("invalid regex %q: %v", p, err)
			}
			if x.Group < 0 || x.Group > re.NumSubexp() {
				return fmt.Errorf("group %d out of range for %q", x.Group, p)
			}
			x.res = append(x.res, re)
		}
	case "kval":
		if len(x.KVal) == 0 {
			return fmt.Errorf("kval extractor needs kval")
		}
	case "json":
		if len(x.JSON) == 0 {
			return fmt.Errorf("json extractor needs json")
		}
		for _, p := range x.JSON {
			st, err := dsl.ParseJSONPath(p)
			if err != nil {
				return err
			}
			x.paths = append(x.paths, st)
		}
	case "dsl":
		if len(x.DSL) == 0 {
			return fmt.Errorf("dsl extractor needs dsl")
		}
		for _, s := range x.DSL {
			e, err := dsl.ParseCached(s)
			if err != nil {
				return err
			}
			x.exprs = append(x.exprs, e)
		}
	default:
		return fmt.Errorf("invalid extractor type %q", x.Type)
	}
	return nil
}
