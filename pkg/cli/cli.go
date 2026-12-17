// Package cli is the Vigil command registry and shared flag helpers. OZ-018
package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/atg06/vigil/pkg/core"
	"github.com/atg06/vigil/pkg/i18n"
	"github.com/atg06/vigil/pkg/scope"
)

// Exit codes.
const (
	ExitClean    = 0
	ExitFindings = 1
	ExitError    = 2
)

// Command is a registered subcommand. Other packages call Register from init().
type Command struct {
	Name    string
	Summary string // shown in help; may be an i18n key (resolved with i18n.T)
	Run     func(args []string) int
}

var (
	mu       sync.RWMutex
	commands = map[string]Command{}
	// Stdout / Stderr are overridable for tests and commands.
	Stdout io.Writer = os.Stdout
	Stderr io.Writer = os.Stderr
)

// Register adds a command; a duplicate name panics (programmer error).
func Register(c Command) {
	if c.Name == "" || c.Run == nil {
		panic("cli: invalid command registration")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := commands[c.Name]; ok {
		panic("cli: duplicate command " + c.Name)
	}
	commands[c.Name] = c
}

// Commands returns registered commands sorted by name.
func Commands() []Command {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Command, 0, len(commands))
	for _, c := range commands {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func lookup(name string) (Command, bool) {
	mu.RLock()
	defer mu.RUnlock()
	c, ok := commands[name]
	return c, ok
}

const banner = `        _       _ _
 __   _(_) __ _(_) |
 \ \ / / |/ _` + "`" + ` | | |
  \ V /| | (_| | | |
   \_/ |_|\__, |_|_|   v%s
          |___/
`

// Banner prints the ASCII logo unless silent.
func Banner(w io.Writer, silent bool) {
	if silent {
		return
	}
	fmt.Fprintf(w, banner, core.Version)
}

// Main dispatches args (os.Args style, args[0] = program) and returns the exit code.
func Main(args []string) int {
	rest := []string{}
	if len(args) > 1 {
		rest = args[1:]
	}
	prescanLang(rest)
	// global leading --lang <x> / --lang=<x> before the subcommand
	for len(rest) > 0 {
		a := strings.TrimLeft(rest[0], "-")
		if rest[0] != a && a == "lang" && len(rest) > 1 {
			rest = rest[2:]
		} else if rest[0] != a && strings.HasPrefix(a, "lang=") {
			rest = rest[1:]
		} else {
			break
		}
	}
	if len(rest) == 0 {
		printHelp(Stdout, false)
		return ExitClean
	}
	name := rest[0]
	switch name {
	case "-h", "--help", "-help":
		name = "help"
	case "-v", "--version", "-version":
		name = "version"
	}
	c, ok := lookup(name)
	if !ok {
		fmt.Fprintln(Stderr, i18n.T("cli.unknown", name))
		fmt.Fprintln(Stderr, i18n.T("cli.help_hint"))
		return ExitError
	}
	return c.Run(rest[1:])
}

// prescanLang applies --lang early so flag help is localized.
func prescanLang(args []string) {
	for i, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == "lang" && i+1 < len(args) {
			i18n.SetLang(args[i+1])
		} else if strings.HasPrefix(a, "lang=") {
			i18n.SetLang(strings.TrimPrefix(a, "lang="))
		}
	}
}

func resolve(s string) string {
	if strings.Contains(s, ".") && !strings.Contains(s, " ") {
		if t := i18n.T(s); t != s {
			return t
		}
	}
	return s
}

func printHelp(w io.Writer, silent bool) {
	Banner(w, silent)
	fmt.Fprintln(w, i18n.T("cli.usage"))
	fmt.Fprintln(w)
	fmt.Fprintln(w, i18n.T("cli.commands"))
	for _, c := range Commands() {
		fmt.Fprintf(w, "  %-12s %s\n", c.Name, resolve(c.Summary))
	}
}

func init() {
	Register(Command{Name: "help", Summary: "cli.help.summary", Run: func(args []string) int {
		printHelp(Stdout, false)
		return ExitClean
	}})
	Register(Command{Name: "version", Summary: "cli.version.summary", Run: func(args []string) int {
		fmt.Fprintln(Stdout, i18n.T("cli.version", core.Version))
		return ExitClean
	}})
}

// Common holds the flags shared by all scanning commands.
type Common struct {
	Scope       string
	Authorized  bool
	Lang        string
	Concurrency int
	RateLimit   int
	Timeout     time.Duration
	Output      string
	Format      string
	Silent      bool
	FailOn      string
}

// CommonFlags registers the shared flags on fs and returns the bound struct.
// Call (*Common).Apply() (or Options()/Guard()) after fs.Parse.
func CommonFlags(fs *flag.FlagSet) *Common {
	d := core.DefaultOptions()
	c := &Common{}
	fs.StringVar(&c.Scope, "scope", "", i18n.T("cli.flag.scope"))
	fs.BoolVar(&c.Authorized, "authorized", false, i18n.T("cli.flag.authorized"))
	fs.StringVar(&c.Lang, "lang", d.Lang, i18n.T("cli.flag.lang"))
	fs.IntVar(&c.Concurrency, "c", d.Concurrency, i18n.T("cli.flag.c"))
	fs.IntVar(&c.RateLimit, "rl", d.RateLimit, i18n.T("cli.flag.rl"))
	fs.DurationVar(&c.Timeout, "timeout", d.Timeout, i18n.T("cli.flag.timeout"))
	fs.StringVar(&c.Output, "o", "", i18n.T("cli.flag.o"))
	fs.StringVar(&c.Format, "format", "", i18n.T("cli.flag.format"))
	fs.BoolVar(&c.Silent, "silent", false, i18n.T("cli.flag.silent"))
	fs.StringVar(&c.FailOn, "fail-on", "high", i18n.T("cli.flag.fail_on"))
	return c
}

// Apply activates the chosen language. Options() calls it implicitly.
func (c *Common) Apply() { i18n.SetLang(c.Lang) }

// Options converts the flags to core.Options.
func (c *Common) Options() core.Options {
	c.Apply()
	return core.Options{Concurrency: c.Concurrency, RateLimit: c.RateLimit, Timeout: c.Timeout, Lang: c.Lang}
}

// Guard loads the scope file (if any) and returns the scope guard.
func (c *Common) Guard() (scope.Guard, error) {
	c.Apply()
	g := scope.Guard{Authorized: c.Authorized}
	if c.Scope != "" {
		s, err := scope.Load(c.Scope)
		if err != nil {
			return g, err
		}
		g.Scope = s
	}
	return g, nil
}

// FailSeverity parses --fail-on; ok=false means "none" (never fail on findings).
func (c *Common) FailSeverity() (sev core.Severity, ok bool, err error) {
	v := strings.ToLower(strings.TrimSpace(c.FailOn))
	if v == "none" || v == "" {
		return 0, false, nil
	}
	s, err := core.ParseSeverity(v)
	if err != nil {
		return 0, false, fmt.Errorf("%s", i18n.T("cli.bad_severity", c.FailOn))
	}
	return s, true, nil
}

// ExitCodeFor returns 1 if any finding meets the --fail-on threshold, else 0; 2 on bad flag.
func (c *Common) ExitCodeFor(fs []core.Finding) int {
	sev, ok, err := c.FailSeverity()
	if err != nil {
		fmt.Fprintln(Stderr, i18n.T("cli.error", err))
		return ExitError
	}
	if !ok {
		return ExitClean
	}
	for _, f := range fs {
		if f.Severity >= sev {
			return ExitFindings
		}
	}
	return ExitClean
}
