// Package targets turns selectors into device sets: the inventory is matched
// with rdcli's selector language, and the result is frozen as a snapshot
// that every mutating fan-out must name. A snapshot cannot drift: the
// devices an approval was given for are the devices the action runs on.
package targets

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bropines/rdcli/pkg/selector"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// Facts gives the cached facts of a device (nil map: none collected).
type Facts func(id string) map[string]string

// Resolver matches selectors against the inventory.
type Resolver struct {
	// Facts backs the fact: key (nil: fact: matches nothing).
	Facts Facts
	// Saved resolves @name (nil: no saved sets).
	Saved func(name string) (string, error)
	Now   func() time.Time
}

// Keys are the selector keys RdMCP adds to rdcli's built-in ones.
var Keys = []string{"strategy", "owner", "fact"}

func (r *Resolver) options() *selector.Options {
	return &selector.Options{
		Keys: map[string]selector.Matcher{
			"strategy": func(d *selector.Device, v string) (bool, error) {
				return globFold(v, inv(d).Strategy), nil
			},
			"owner": func(d *selector.Device, v string) (bool, error) {
				return globFold(v, inv(d).Owner), nil
			},
			"fact": func(d *selector.Device, v string) (bool, error) {
				if r.Facts == nil {
					return false, nil
				}
				return matchFact(r.Facts(d.ID), v)
			},
		},
		Saved: r.Saved,
		Now:   r.Now,
	}
}

func inv(d *selector.Device) *inventory.Device {
	if x, ok := d.Extra.(*inventory.Device); ok {
		return x
	}
	return &inventory.Device{}
}

// SelectorDevice converts an inventory device for the selector.
func SelectorDevice(d *inventory.Device) *selector.Device {
	sd := &selector.Device{
		ID: d.ID, Alias: d.Alias, Hostname: d.Hostname, User: d.OSUser,
		OS: d.OSFamily, Platform: d.OS, Version: d.ClientVersion, Note: d.Note,
		Tags: d.Tags, Books: d.Books, Extra: d,
	}
	if d.Group != "" {
		sd.Groups = []string{d.Group}
	}
	if d.Presence.Known {
		online := d.Presence.Online
		sd.Online = &online
	}
	if d.Presence.LastSeen != nil {
		sd.LastSeen = *d.Presence.LastSeen
	}
	return sd
}

// Selection is the result of matching selectors.
type Selection struct {
	Selector string             // canonical text, for snapshots and the audit
	Devices  []inventory.Device // sorted by ID
}

// ErrEmptySelector: no selector given. Use "all" or "*" to mean every device.
var ErrEmptySelector = errors.New("targets: empty selector (say \"all\" to mean every device)")

// Select matches selectors (OR between them) against the view.
func (r *Resolver) Select(v *inventory.View, selectors ...string) (*Selection, error) {
	var exprs []*selector.Expr
	var canon []string
	for _, s := range selectors {
		if strings.TrimSpace(s) == "" {
			continue
		}
		e, err := selector.Parse(s, r.options())
		if err != nil {
			return nil, err
		}
		exprs = append(exprs, e)
		canon = append(canon, e.String())
	}
	if len(exprs) == 0 {
		return nil, ErrEmptySelector
	}
	devs := make([]*selector.Device, len(v.Devices))
	for i := range v.Devices {
		devs[i] = SelectorDevice(&v.Devices[i])
	}
	got, err := selector.Select(devs, exprs...)
	if err != nil {
		return nil, err
	}
	sel := &Selection{Selector: strings.Join(canon, " | ")}
	for _, d := range got {
		sel.Devices = append(sel.Devices, *inv(d))
	}
	slices.SortFunc(sel.Devices, func(a, b inventory.Device) int { return strings.Compare(a.ID, b.ID) })
	return sel, nil
}

// matchFact matches "name<op>value" against facts: op is one of = != < <= >
// >=; numbers compare as numbers, text with = and != as a case-insensitive
// glob. "name" alone means the fact exists and is not empty.
func matchFact(facts map[string]string, expr string) (bool, error) {
	i := strings.IndexAny(expr, "=!<>")
	if i < 0 {
		return facts[strings.ToLower(expr)] != "", nil
	}
	name := strings.ToLower(strings.TrimSpace(expr[:i]))
	rest := expr[i:]
	op := ""
	for _, cand := range []string{"!=", "<=", ">=", "=", "<", ">"} {
		if strings.HasPrefix(rest, cand) {
			op = cand
			break
		}
	}
	if name == "" || op == "" {
		return false, fmt.Errorf("fact: want name<op>value, got %q", expr)
	}
	want := strings.TrimSpace(rest[len(op):])
	have, ok := facts[name]
	if !ok {
		return false, nil
	}
	hn, herr := strconv.ParseFloat(strings.TrimSpace(have), 64)
	wn, werr := strconv.ParseFloat(want, 64)
	if herr == nil && werr == nil {
		switch op {
		case "=":
			return hn == wn, nil
		case "!=":
			return hn != wn, nil
		case "<":
			return hn < wn, nil
		case "<=":
			return hn <= wn, nil
		case ">":
			return hn > wn, nil
		case ">=":
			return hn >= wn, nil
		}
	}
	switch op {
	case "=":
		return globFold(want, have), nil
	case "!=":
		return !globFold(want, have), nil
	}
	return false, fmt.Errorf("fact: %s compares numbers, but %q or %q is not one", op, have, want)
}

func globFold(pattern, s string) bool {
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(s))
	return err == nil && ok
}

// Snapshot is a frozen set of devices.
type Snapshot struct {
	ID       string    `json:"snapshot_id"`
	Selector string    `json:"selector"`
	IDs      []string  `json:"device_ids"` // sorted
	Hash     string    `json:"targets_sha256"`
	Created  time.Time `json:"created_at"`
	Expires  time.Time `json:"expires_at"`
}

// TargetsHash is the SHA-256 of the sorted device IDs, one per line. It
// binds approvals to the exact set of devices.
func TargetsHash(ids []string) string {
	s := slices.Clone(ids)
	slices.Sort(s)
	h := sha256.Sum256([]byte(strings.Join(s, "\n")))
	return hex.EncodeToString(h[:])
}

// Snapshots keeps snapshots for a while, in memory.
type Snapshots struct {
	TTL time.Duration // default 30 minutes
	Now func() time.Time

	mu   sync.Mutex
	byID map[string]*Snapshot
}

// ErrSnapshotUnknown: no such snapshot, or it expired.
var ErrSnapshotUnknown = errors.New("targets: unknown or expired snapshot: resolve the targets again")

func (s *Snapshots) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Put freezes a selection.
func (s *Snapshots) Put(sel *Selection) *Snapshot {
	ttl := s.TTL
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	ids := make([]string, len(sel.Devices))
	for i, d := range sel.Devices {
		ids[i] = d.ID
	}
	slices.Sort(ids)
	var b [8]byte
	rand.Read(b[:])
	now := s.now()
	snap := &Snapshot{ID: "s-" + hex.EncodeToString(b[:]), Selector: sel.Selector, IDs: ids,
		Hash: TargetsHash(ids), Created: now, Expires: now.Add(ttl)}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byID == nil {
		s.byID = map[string]*Snapshot{}
	}
	for id, old := range s.byID {
		if !now.Before(old.Expires) {
			delete(s.byID, id)
		}
	}
	s.byID[snap.ID] = snap
	return snap
}

// Get returns a live snapshot.
func (s *Snapshots) Get(id string) (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.byID[id]
	if !ok || !s.now().Before(snap.Expires) {
		delete(s.byID, id)
		return nil, ErrSnapshotUnknown
	}
	return snap, nil
}

// Matcher compiles a selector for policy rules. A device the selector
// cannot evaluate (a bad fact comparison) does not match.
func (r *Resolver) Matcher(s string) (func(d *inventory.Device) bool, error) {
	e, err := selector.Parse(s, r.options())
	if err != nil {
		return nil, err
	}
	return func(d *inventory.Device) bool {
		ok, err := e.Match(SelectorDevice(d))
		return err == nil && ok
	}, nil
}
