// Package runbook loads named, reviewed scripts with typed parameters.
//
// A runbook lets an operator grant "runbook:clean-temp" instead of exec:
// the agent picks the runbook and its parameters, never the script. The
// parameters are checked against their type, choices and pattern, then set
// as quoted variables ahead of the script ($p_name in PowerShell, $p_name in
// sh): they are never spliced into the script text.
//
// Runbooks come built in (see builtin/) and from *.yaml files in a
// directory; a file replaces a built-in runbook of the same name.
package runbook

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/bropines/rdmcp/pkg/inventory"
)

//go:embed builtin/*.yaml
var builtin embed.FS

// Param is one parameter of a runbook.
type Param struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description,omitempty"`
	Type        string   `yaml:"type" json:"type"` // string (default), int, bool, enum
	Values      []string `yaml:"values" json:"values,omitempty"`
	Pattern     string   `yaml:"pattern" json:"pattern,omitempty"`
	Min         *int     `yaml:"min" json:"min,omitempty"`
	Max         *int     `yaml:"max" json:"max,omitempty"`
	Required    bool     `yaml:"required" json:"required,omitempty"`
	Default     string   `yaml:"default" json:"default,omitempty"`

	re *regexp.Regexp
}

// Runbook is one named script.
type Runbook struct {
	Name        string  `yaml:"name" json:"name"`
	Description string  `yaml:"description" json:"description"`
	Params      []Param `yaml:"params" json:"params,omitempty"`
	Windows     string  `yaml:"windows" json:"-"`
	Posix       string  `yaml:"posix" json:"-"`
	Linux       string  `yaml:"linux" json:"-"`
	MacOS       string  `yaml:"macos" json:"-"`
	// ReadOnly: the script changes nothing; polite mode does not hold it.
	ReadOnly bool `yaml:"read_only" json:"read_only,omitempty"`
	// Approve: always ask a human. Dangerous: also ask, and say why.
	Approve   bool   `yaml:"approve" json:"approve,omitempty"`
	Dangerous bool   `yaml:"dangerous" json:"dangerous,omitempty"`
	Timeout   string `yaml:"timeout" json:"timeout,omitempty"`

	Source  string        `yaml:"-" json:"source"` // "builtin" or the file
	timeout time.Duration // parsed Timeout
}

// OS lists the OS families the runbook has a script for.
func (r *Runbook) OS() []string {
	var out []string
	if r.Windows != "" {
		out = append(out, inventory.OSWindows)
	}
	if r.Linux != "" || r.Posix != "" {
		out = append(out, inventory.OSLinux)
	}
	if r.MacOS != "" || r.Posix != "" {
		out = append(out, inventory.OSMacOS)
	}
	return out
}

// TimeoutOr is the runbook's timeout, or def when it sets none.
func (r *Runbook) TimeoutOr(def time.Duration) time.Duration {
	if r.timeout > 0 {
		return r.timeout
	}
	return def
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var paramRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Reserved names: facts is facts_collect's built-in probe.
var reserved = []string{"facts"}

func (r *Runbook) check() error {
	if !nameRE.MatchString(r.Name) {
		return fmt.Errorf("name %q: want lowercase letters, digits and dashes", r.Name)
	}
	if slices.Contains(reserved, r.Name) {
		return fmt.Errorf("name %q is reserved", r.Name)
	}
	if strings.TrimSpace(r.Description) == "" {
		return fmt.Errorf("%s: description is required (the agent picks runbooks by it)", r.Name)
	}
	if len(r.OS()) == 0 {
		return fmt.Errorf("%s: no script (windows, posix, linux or macos)", r.Name)
	}
	if r.Timeout != "" {
		d, err := time.ParseDuration(r.Timeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: timeout %q", r.Name, r.Timeout)
		}
		r.timeout = d
	}
	seen := map[string]bool{}
	for i := range r.Params {
		p := &r.Params[i]
		if !paramRE.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("%s: parameter name %q", r.Name, p.Name)
		}
		seen[p.Name] = true
		switch p.Type {
		case "":
			p.Type = "string"
		case "string", "int", "bool":
		case "enum":
			if len(p.Values) == 0 {
				return fmt.Errorf("%s.%s: enum without values", r.Name, p.Name)
			}
		default:
			return fmt.Errorf("%s.%s: type %q (want string, int, bool or enum)", r.Name, p.Name, p.Type)
		}
		if p.Pattern != "" {
			re, err := regexp.Compile(`^(?:` + p.Pattern + `)$`)
			if err != nil {
				return fmt.Errorf("%s.%s: pattern: %v", r.Name, p.Name, err)
			}
			p.re = re
		}
		if p.Default != "" {
			if _, err := p.value(p.Default); err != nil {
				return fmt.Errorf("%s.%s: default: %v", r.Name, p.Name, err)
			}
		}
	}
	return nil
}

// maxValue bounds a string parameter.
const maxValue = 1024

func (p *Param) value(v string) (string, error) {
	for _, c := range v {
		if c < 0x20 || c == 0x7f {
			return "", errors.New("control characters are not allowed")
		}
	}
	switch p.Type {
	case "int":
		n, err := strconv.Atoi(v)
		if err != nil {
			return "", fmt.Errorf("%q is not a whole number", v)
		}
		if p.Min != nil && n < *p.Min || p.Max != nil && n > *p.Max {
			return "", fmt.Errorf("%d is out of range%s", n, rangeNote(p))
		}
		return strconv.Itoa(n), nil
	case "bool":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return "", fmt.Errorf("%q is not true or false", v)
		}
		return strconv.FormatBool(b), nil
	case "enum":
		if !slices.Contains(p.Values, v) {
			return "", fmt.Errorf("%q is not one of %s", v, strings.Join(p.Values, ", "))
		}
	}
	if len(v) > maxValue {
		return "", fmt.Errorf("longer than %d bytes", maxValue)
	}
	if p.re != nil && !p.re.MatchString(v) {
		return "", fmt.Errorf("%q does not match %s", v, p.Pattern)
	}
	return v, nil
}

func rangeNote(p *Param) string {
	switch {
	case p.Min != nil && p.Max != nil:
		return fmt.Sprintf(" %d..%d", *p.Min, *p.Max)
	case p.Min != nil:
		return fmt.Sprintf(" (min %d)", *p.Min)
	case p.Max != nil:
		return fmt.Sprintf(" (max %d)", *p.Max)
	}
	return ""
}

// Bind checks arguments against the parameters and fills defaults.
func (r *Runbook) Bind(args map[string]any) (map[string]string, error) {
	out := map[string]string{}
	for k := range args {
		if !slices.ContainsFunc(r.Params, func(p Param) bool { return p.Name == k }) {
			return nil, fmt.Errorf("runbook %s has no parameter %q", r.Name, k)
		}
	}
	for i := range r.Params {
		p := &r.Params[i]
		raw, ok := args[p.Name]
		var v string
		switch {
		case ok && raw != nil:
			v = fmt.Sprint(raw)
			if f, isF := raw.(float64); isF && f == float64(int64(f)) {
				v = strconv.FormatInt(int64(f), 10) // JSON numbers
			}
		case p.Default != "":
			v = p.Default
		case p.Required:
			return nil, fmt.Errorf("runbook %s: parameter %s is required", r.Name, p.Name)
		default:
			out[p.Name] = ""
			continue
		}
		val, err := p.value(v)
		if err != nil {
			return nil, fmt.Errorf("runbook %s: parameter %s: %v", r.Name, p.Name, err)
		}
		out[p.Name] = val
	}
	return out, nil
}

// Command is the script for an OS family with the bound parameters set as
// quoted variables ahead of it; false when the runbook has no script there.
func (r *Runbook) Command(osFamily string, vals map[string]string) (string, bool) {
	var script string
	switch osFamily {
	case inventory.OSWindows:
		script = r.Windows
	case inventory.OSLinux:
		script = firstNonEmpty(r.Linux, r.Posix)
	case inventory.OSMacOS:
		script = firstNonEmpty(r.MacOS, r.Posix)
	}
	if script == "" {
		return "", false
	}
	names := make([]string, 0, len(vals))
	for k := range vals {
		names = append(names, k)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, k := range names {
		if osFamily == inventory.OSWindows {
			fmt.Fprintf(&b, "$p_%s='%s'\n", k, strings.ReplaceAll(vals[k], "'", "''"))
		} else {
			fmt.Fprintf(&b, "p_%s='%s'\n", k, strings.ReplaceAll(vals[k], "'", `'\''`))
		}
	}
	b.WriteString(strings.TrimRight(script, "\n"))
	return b.String(), true
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// Set is the runbooks by name.
type Set map[string]*Runbook

// Names lists the runbooks in order.
func (s Set) Names() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Load reads the built-in runbooks, then *.yaml in dir ("" none; a missing
// directory is not an error).
func Load(dir string) (Set, error) {
	s := Set{}
	ents, _ := fs.ReadDir(builtin, "builtin")
	for _, e := range ents {
		b, _ := builtin.ReadFile("builtin/" + e.Name())
		if err := s.add(b, "builtin"); err != nil {
			return nil, fmt.Errorf("built-in runbook %s: %w", e.Name(), err)
		}
	}
	if dir == "" {
		return s, nil
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := s.add(b, f); err != nil {
			return nil, fmt.Errorf("runbook %s: %w", f, err)
		}
	}
	return s, nil
}

func (s Set) add(b []byte, source string) error {
	var r Runbook
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return err
	}
	if err := r.check(); err != nil {
		return err
	}
	r.Source = source
	s[r.Name] = &r
	return nil
}
