// Package policy decides what the agent may do on which device.
//
// Two layers must both allow an action:
//
//  1. the local policy of this RdMCP (rules matched against inventory
//     devices, first match wins, no match means read only);
//  2. the grants of the agent's account on the panel (rdpanel or RustDesk
//     Server Pro), when a Remote layer is configured.
//
// On top of that, mass and dangerous actions need a human approval that the
// agent cannot give itself (see Decision.NeedApproval).
package policy

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// Level is a kind of access.
type Level string

const (
	// Read: inventory, facts from built-in read-only probes, listing and
	// reading files.
	Read Level = "read"
	// Screen: see the device's screen (screenshots). Kept apart from Read:
	// a screen shows whatever the person at the device is working on.
	Screen Level = "screen"
	// Runbook: run only approved runbooks (named, reviewed scripts).
	Runbook Level = "runbook"
	// Exec: arbitrary commands and shells. Implies Runbook.
	Exec Level = "exec"
	// Write: create and overwrite files.
	Write Level = "write"
	// Forward: port forwarding.
	Forward Level = "forward"
	// Dangerous: actions with no undo or wide blast radius (power, delete
	// trees, mass changes). Always needs an approval.
	Dangerous Level = "dangerous"
)

// Levels lists every level in display order.
var Levels = []Level{Read, Screen, Runbook, Exec, Write, Forward, Dangerous}

// ParseLevel parses a level name; "all" is not a level (see ParseGrants).
func ParseLevel(s string) (Level, error) {
	l := Level(strings.ToLower(strings.TrimSpace(s)))
	if slices.Contains(Levels, l) {
		return l, nil
	}
	return "", fmt.Errorf("unknown access level %q (want one of %s)", s, levelList())
}

func levelList() string {
	s := make([]string, len(Levels))
	for i, l := range Levels {
		s[i] = string(l)
	}
	return strings.Join(s, ", ")
}

// Grants is a set of levels, optionally narrowed to some runbooks.
type Grants struct {
	levels map[Level]bool
	// runbooks limits Runbook to these names; empty means any approved runbook.
	runbooks []string
}

// ParseGrants parses "read,exec", "all" or "runbook:clean-temp".
func ParseGrants(items ...string) (Grants, error) {
	g := Grants{levels: map[Level]bool{Read: true}}
	for _, it := range items {
		for _, s := range strings.Split(it, ",") {
			s = strings.TrimSpace(s)
			switch {
			case s == "":
			case strings.EqualFold(s, "all"):
				for _, l := range Levels {
					g.levels[l] = true
				}
			case strings.HasPrefix(strings.ToLower(s), "runbook:"):
				g.levels[Runbook] = true
				g.runbooks = append(g.runbooks, s[len("runbook:"):])
			default:
				l, err := ParseLevel(s)
				if err != nil {
					return Grants{}, err
				}
				g.levels[l] = true
			}
		}
	}
	return g, nil
}

// Has reports whether g grants l. Exec implies Runbook.
func (g Grants) Has(l Level) bool {
	return g.levels[l] || (l == Runbook && g.levels[Exec])
}

// RunbookAllowed reports whether g allows running the named runbook.
func (g Grants) RunbookAllowed(name string) bool {
	if g.levels[Exec] {
		return true
	}
	return g.levels[Runbook] && (len(g.runbooks) == 0 || slices.Contains(g.runbooks, name))
}

// List returns the granted levels in display order.
func (g Grants) List() []Level {
	var out []Level
	for _, l := range Levels {
		if g.Has(l) {
			out = append(out, l)
		}
	}
	return out
}

// Matcher selects devices; the selector package provides the real one.
type Matcher interface {
	Match(d *inventory.Device) bool
}

// MatcherFunc adapts a function to Matcher.
type MatcherFunc func(d *inventory.Device) bool

// Match implements Matcher.
func (f MatcherFunc) Match(d *inventory.Device) bool { return f(d) }

// Rule grants levels on the devices its selector matches.
type Rule struct {
	Selector string // shown in decisions
	Match    Matcher
	Grants   Grants
	// AlwaysApprove: any non-read action on these devices needs an approval.
	AlwaysApprove bool
	// Polite: commands wait for the device to be idle this long; 0 inherits
	// Policy.Polite, a negative value turns polite mode off here.
	Polite time.Duration
	// Maintenance: changes run only inside these windows (unset: Policy's).
	// OutsideDeny refuses them outside; otherwise a human approves.
	Maintenance Windows
	OutsideDeny bool
}

// Remote is the panel layer: what the agent's account may do on a device.
// ok=false means the panel does not know the device, which denies.
type Remote interface {
	Grants(d *inventory.Device) (g Grants, ok bool)
}

// Policy is the local layer plus the optional remote one.
type Policy struct {
	Rules  []Rule
	Remote Remote // nil: the local policy alone decides
	// MaxTargetsWithoutApproval: a non-read action on more devices needs an
	// approval. 0 means the default (5).
	MaxTargetsWithoutApproval int
	// Polite: the default idle threshold of polite mode (0: off).
	Polite time.Duration
	// Maintenance and OutsideDeny: the default maintenance windows.
	Maintenance Windows
	OutsideDeny bool
}

// DefaultMaxTargets is the mass action threshold when none is set.
const DefaultMaxTargets = 5

// Request is one intended action.
type Request struct {
	Level   Level
	Runbook string // for Level == Runbook
	Devices []inventory.Device
}

// Denial is why one device is refused.
type Denial struct {
	Device string `json:"device"`
	Reason string `json:"reason"`
}

// Decision is the policy's answer for a request.
type Decision struct {
	Allowed      []string `json:"allowed"` // device IDs
	Denied       []Denial `json:"denied,omitempty"`
	NeedApproval bool     `json:"need_approval"`
	Why          []string `json:"why,omitempty"` // reasons an approval is needed
}

// ErrNoDevices: the request names no device.
var ErrNoDevices = errors.New("policy: no target devices")

// Decide evaluates req. Devices refused by either layer are listed in Denied
// and must not be touched; the rest may proceed, after an approval when
// NeedApproval is set.
func (p *Policy) Decide(req Request) (Decision, error) {
	if len(req.Devices) == 0 {
		return Decision{}, ErrNoDevices
	}
	if !slices.Contains(Levels, req.Level) {
		return Decision{}, fmt.Errorf("policy: unknown level %q", req.Level)
	}
	var d Decision
	approveAll := false
	for i := range req.Devices {
		dev := &req.Devices[i]
		local, rule := p.local(dev)
		if reason := refuse(local, req, "local policy"+ruleNote(rule)); reason != "" {
			d.Denied = append(d.Denied, Denial{dev.ID, reason})
			continue
		}
		if p.Remote != nil {
			rg, ok := p.Remote.Grants(dev)
			if !ok {
				d.Denied = append(d.Denied, Denial{dev.ID, "the panel account has no access to this device"})
				continue
			}
			if reason := refuse(rg, req, "panel account"); reason != "" {
				d.Denied = append(d.Denied, Denial{dev.ID, reason})
				continue
			}
		}
		if rule != nil && rule.AlwaysApprove && req.Level != Read {
			approveAll = true
		}
		d.Allowed = append(d.Allowed, dev.ID)
	}
	sort.Strings(d.Allowed)

	if req.Level == Read || len(d.Allowed) == 0 {
		return d, nil
	}
	max := p.MaxTargetsWithoutApproval
	if max <= 0 {
		max = DefaultMaxTargets
	}
	if req.Level == Dangerous {
		d.Why = append(d.Why, "dangerous actions always need an approval")
	}
	if len(d.Allowed) > max {
		d.Why = append(d.Why, fmt.Sprintf("%d devices, more than %d without approval", len(d.Allowed), max))
	}
	if approveAll {
		d.Why = append(d.Why, "a rule requires approval for these devices")
	}
	d.NeedApproval = len(d.Why) > 0
	return d, nil
}

// Effective is what the agent may do on one device, both layers applied.
type Effective struct {
	Levels []Level `json:"levels"`
	Rule   string  `json:"rule,omitempty"` // the local rule that matched
	// Remote: the panel layer was consulted; RemoteDenied: it refuses the device.
	Remote        bool `json:"panel_layer"`
	RemoteDenied  bool `json:"panel_denies,omitempty"`
	AlwaysApprove bool `json:"always_approve,omitempty"`
	// Polite: commands run only after this much idle input (polite mode).
	Polite string `json:"polite_idle,omitempty"`
	// Maintenance: the windows changes are allowed in.
	Maintenance string `json:"maintenance,omitempty"`
}

// EffectiveFor reports the levels both layers grant on d.
func (p *Policy) EffectiveFor(d *inventory.Device) Effective {
	local, rule := p.local(d)
	e := Effective{Remote: p.Remote != nil}
	if rule != nil {
		e.Rule, e.AlwaysApprove = rule.Selector, rule.AlwaysApprove
	}
	if pl := p.PoliteFor(d); pl > 0 {
		e.Polite = pl.String()
	}
	if w, deny := p.MaintenanceFor(d); w.Set() {
		e.Maintenance = w.Text
		if deny {
			e.Maintenance += " (outside: refused)"
		} else {
			e.Maintenance += " (outside: approval)"
		}
	}
	var rg Grants
	if p.Remote != nil {
		var ok bool
		rg, ok = p.Remote.Grants(d)
		if !ok {
			e.RemoteDenied = true
			return e
		}
	}
	for _, l := range Levels {
		if local.Has(l) && (p.Remote == nil || rg.Has(l)) {
			e.Levels = append(e.Levels, l)
		}
	}
	return e
}

// local returns the grants of the first matching rule (read only if none).
func (p *Policy) local(d *inventory.Device) (Grants, *Rule) {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Match != nil && r.Match.Match(d) {
			return r.Grants, r
		}
	}
	g, _ := ParseGrants()
	return g, nil
}

func refuse(g Grants, req Request, layer string) string {
	if req.Level == Runbook {
		if !g.RunbookAllowed(req.Runbook) {
			return fmt.Sprintf("%s does not allow runbook %q", layer, req.Runbook)
		}
		return ""
	}
	if !g.Has(req.Level) {
		return fmt.Sprintf("%s does not grant %s", layer, req.Level)
	}
	return ""
}

func ruleNote(r *Rule) string {
	if r == nil {
		return " (no rule matches: read only)"
	}
	return fmt.Sprintf(" (rule %q)", r.Selector)
}

// PoliteFor is the idle threshold of polite mode on d (0: off).
func (p *Policy) PoliteFor(d *inventory.Device) time.Duration {
	_, rule := p.local(d)
	switch {
	case rule != nil && rule.Polite < 0:
		return 0
	case rule != nil && rule.Polite > 0:
		return rule.Polite
	}
	return max(p.Polite, 0)
}

// MaintenanceFor is the maintenance windows on d and whether changes are
// refused outside them (otherwise they need an approval).
func (p *Policy) MaintenanceFor(d *inventory.Device) (Windows, bool) {
	_, rule := p.local(d)
	if rule != nil && rule.Maintenance.Set() {
		return rule.Maintenance, rule.OutsideDeny
	}
	return p.Maintenance, p.OutsideDeny
}
