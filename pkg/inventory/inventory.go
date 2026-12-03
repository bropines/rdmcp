package inventory

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// View is the merged inventory at one moment.
type View struct {
	Devices   []Device  `json:"devices"` // sorted by ID
	Groups    []Group   `json:"groups"`
	FetchedAt time.Time `json:"fetched_at"`
	// Errors lists providers that failed. Their devices are missing or come
	// from the previous successful fetch (see Stale).
	Errors []ProviderError `json:"errors,omitempty"`
	byID   map[string]int
}

// ProviderError is a failed provider fetch.
type ProviderError struct {
	Provider string `json:"provider"`
	Error    string `json:"error"`
	// Stale: the provider's previous snapshot was used instead.
	Stale bool `json:"stale,omitempty"`
}

// Device returns the device with the given RustDesk ID.
func (v *View) Device(id string) (Device, bool) {
	i, ok := v.byID[id]
	if !ok {
		return Device{}, false
	}
	return v.Devices[i], true
}

// Merge joins provider snapshots by RustDesk ID. Earlier snapshots win for
// scalar fields; list fields are unioned. names[i] is the provider of snaps[i].
func Merge(names []string, snaps []*Snapshot) *View {
	v := &View{byID: map[string]int{}}
	for i, s := range snaps {
		if s == nil {
			continue
		}
		for _, d := range s.Devices {
			if d.ID == "" {
				continue
			}
			d.Sources = addUnique(nil, d.Sources...)
			d.Sources = addUnique(d.Sources, names[i])
			j, ok := v.byID[d.ID]
			if !ok {
				if d.OSFamily == "" {
					d.OSFamily = OSFamily(d.OS)
				}
				v.byID[d.ID] = len(v.Devices)
				v.Devices = append(v.Devices, d)
				continue
			}
			mergeInto(&v.Devices[j], &d)
		}
		v.Groups = append(v.Groups, s.Groups...)
	}
	sort.Slice(v.Devices, func(a, b int) bool { return v.Devices[a].ID < v.Devices[b].ID })
	for i, d := range v.Devices {
		v.byID[d.ID] = i
	}
	return v
}

func mergeInto(dst, src *Device) {
	str := func(d *string, s string) {
		if *d == "" {
			*d = s
		}
	}
	str(&dst.Alias, src.Alias)
	str(&dst.Hostname, src.Hostname)
	str(&dst.OS, src.OS)
	str(&dst.OSUser, src.OSUser)
	str(&dst.CPU, src.CPU)
	str(&dst.Memory, src.Memory)
	str(&dst.ClientVersion, src.ClientVersion)
	str(&dst.Owner, src.Owner)
	str(&dst.Group, src.Group)
	str(&dst.Strategy, src.Strategy)
	str(&dst.Note, src.Note)
	if dst.OSFamily == "" {
		dst.OSFamily = src.OSFamily
		if dst.OSFamily == "" {
			dst.OSFamily = OSFamily(dst.OS)
		}
	}
	dst.Tags = addUnique(dst.Tags, src.Tags...)
	dst.Books = addUnique(dst.Books, src.Books...)
	dst.Sources = addUnique(dst.Sources, src.Sources...)
	dst.HasPassword = dst.HasPassword || src.HasPassword
	if !dst.Presence.Known && src.Presence.Known {
		dst.Presence = src.Presence
	}
	if dst.Access == nil {
		dst.Access = src.Access
	}
}

// Inventory caches the merged view of several providers.
type Inventory struct {
	providers []Provider
	ttl       time.Duration
	now       func() time.Time

	mu   sync.Mutex // held during a fetch, so concurrent callers share it
	view *View
	last map[string]*Snapshot // last good snapshot per provider
}

// New returns an inventory over providers, refetched when older than ttl.
// Provider order sets merge priority (see Merge).
func New(ttl time.Duration, providers ...Provider) *Inventory {
	return &Inventory{providers: providers, ttl: ttl, now: time.Now, last: map[string]*Snapshot{}}
}

// View returns the cached view, refetching it when older than the TTL.
func (inv *Inventory) View(ctx context.Context) (*View, error) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	if inv.view != nil && inv.now().Sub(inv.view.FetchedAt) < inv.ttl {
		return inv.view, nil
	}
	return inv.refreshLocked(ctx)
}

// Refresh refetches every provider now.
func (inv *Inventory) Refresh(ctx context.Context) (*View, error) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	return inv.refreshLocked(ctx)
}

// ErrNoProviders: the inventory has nothing to ask.
var ErrNoProviders = errors.New("inventory: no providers configured")

func (inv *Inventory) refreshLocked(ctx context.Context) (*View, error) {
	if len(inv.providers) == 0 {
		return nil, ErrNoProviders
	}
	type result struct {
		snap *Snapshot
		err  error
	}
	res := make([]result, len(inv.providers))
	var wg sync.WaitGroup
	for i, p := range inv.providers {
		wg.Go(func() {
			s, err := p.Fetch(ctx)
			res[i] = result{s, err}
		})
	}
	wg.Wait()

	names := make([]string, len(inv.providers))
	snaps := make([]*Snapshot, len(inv.providers))
	var errs []ProviderError
	failed := 0
	for i, p := range inv.providers {
		names[i] = p.Name()
		if res[i].err == nil {
			snaps[i] = res[i].snap
			inv.last[p.Name()] = res[i].snap
			continue
		}
		failed++
		pe := ProviderError{Provider: p.Name(), Error: res[i].err.Error()}
		if old := inv.last[p.Name()]; old != nil {
			snaps[i], pe.Stale = old, true
		}
		errs = append(errs, pe)
	}
	if failed == len(inv.providers) && inv.view == nil {
		return nil, fmt.Errorf("inventory: every provider failed: %s: %s", errs[0].Provider, errs[0].Error)
	}
	v := Merge(names, snaps)
	v.FetchedAt = inv.now()
	v.Errors = errs
	inv.view = v
	return v, nil
}
