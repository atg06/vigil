package templates

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/atg06/vigil/pkg/templates/dsl"
)

// target is a parsed scan target (URL, host or host:port).
type target struct {
	Raw      string
	Scheme   string // as given ("" when the target had none)
	HTTP     string // scheme used for http blocks
	Host     string // hostname / IP without port or brackets
	Port     string // explicit or scheme default; "" for bare hosts
	Explicit bool   // port was written in the target
	Path     string
}

func (t *target) hostForURL() string {
	if strings.Contains(t.Host, ":") {
		return "[" + t.Host + "]"
	}
	return t.Host
}

// hostPort is host[:port] as written (explicit port only).
func (t *target) hostPort() string {
	if t.Explicit {
		return net.JoinHostPort(t.Host, t.Port)
	}
	return t.hostForURL()
}

// httpHostPort is host[:port] with the port omitted when it is the scheme default.
func (t *target) httpHostPort() string {
	if t.Explicit && !((t.HTTP == "http" && t.Port == "80") || (t.HTTP == "https" && t.Port == "443")) {
		return net.JoinHostPort(t.Host, t.Port)
	}
	return t.hostForURL()
}

func parseTarget(raw string) (*target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty target")
	}
	t := &target{Raw: raw}
	var u *url.URL
	var err error
	if strings.Contains(s, "://") {
		u, err = url.Parse(s)
		if err == nil {
			t.Scheme = strings.ToLower(u.Scheme)
		}
	} else {
		u, err = url.Parse("//" + s)
	}
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target %q", raw)
	}
	t.Host = u.Hostname()
	t.Path = u.EscapedPath()
	if p := u.Port(); p != "" {
		t.Port, t.Explicit = p, true
	}
	t.HTTP = t.Scheme
	if t.HTTP == "" {
		if t.Port == "443" || t.Port == "8443" {
			t.HTTP = "https"
		} else {
			t.HTTP = "http"
		}
	}
	if t.Port == "" {
		switch t.Scheme {
		case "http":
			t.Port = "80"
		case "https":
			t.Port = "443"
		}
	}
	return t, nil
}

// baseVars builds the built-in template variables for the target.
func (t *target) baseVars() map[string]any {
	root := t.HTTP + "://" + t.httpHostPort()
	path := strings.TrimRight(t.Path, "/")
	port := t.Port
	if port == "" && t.Scheme == "" {
		port = map[string]string{"http": "80", "https": "443"}[t.HTTP]
		if !t.Explicit {
			port = ""
		}
	}
	return map[string]any{
		"BaseURL":  root + path,
		"RootURL":  root,
		"Hostname": t.hostPort(),
		"Host":     t.Host,
		"FQDN":     t.Host,
		"Port":     port,
		"Path":     t.Path,
		"Scheme":   t.HTTP,
	}
}

var tmplRe = regexp.MustCompile(`\{\{\s*([^{}]+?)\s*\}\}`)

const randAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func randStr(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = randAlphabet[rand.IntN(len(randAlphabet))]
	}
	return string(b)
}

// render substitutes {{name}} references. Unknown names are left untouched;
// `randstr` / `randstr_N` are generated once per vars map; inner expressions with
// a call such as {{to_lower(Host)}} are evaluated with the DSL.
func render(s string, vars map[string]any) string {
	if !strings.Contains(s, "{{") {
		return s
	}
	return tmplRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := strings.TrimSpace(m[2 : len(m)-2])
		if v, ok := vars[inner]; ok {
			return dsl.Format(dsl.Normalize(v))
		}
		if inner == "randstr" || strings.HasPrefix(inner, "randstr_") {
			v := randStr(27)
			vars[inner] = v
			return v
		}
		if strings.Contains(inner, "(") {
			if e, err := dsl.ParseCached(inner); err == nil {
				if v, err := e.Eval(vars); err == nil {
					return dsl.Format(v)
				}
			}
		}
		return m
	})
}

func copyVars(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+8)
	for k, v := range m {
		out[k] = v
	}
	return out
}
