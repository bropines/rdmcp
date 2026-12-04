// Package inventory is the fleet inventory of RdMCP: what devices exist, what
// is known about each, and how they are grouped. Providers (rdpanel, RustDesk
// Server Pro) report devices; Merge joins their reports by RustDesk ID.
//
// Nothing here connects to a device. Credentials never pass through this
// package: a provider reports at most whether a password is stored.
package inventory

import (
	"context"
	"slices"
	"strings"
	"time"
)

// OS families, the same set rdpanel uses (store.OSFamilies).
const (
	OSWindows = "windows"
	OSMacOS   = "macos"
	OSLinux   = "linux"
	OSAndroid = "android"
	OSIOS     = "ios"
	OSOther   = "other"
)

// Device is one machine as the inventory knows it. Zero values mean unknown.
type Device struct {
	ID       string `json:"id"` // RustDesk ID, the join key across providers
	Alias    string `json:"alias,omitempty"`
	Hostname string `json:"hostname,omitempty"`

	OS            string `json:"os,omitempty"`        // as reported by the client
	OSFamily      string `json:"os_family,omitempty"` // one of the OS* constants
	OSUser        string `json:"os_user,omitempty"`   // user logged in at the last sysinfo
	CPU           string `json:"cpu,omitempty"`
	Memory        string `json:"memory,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`

	Owner    string   `json:"owner,omitempty"` // panel user owning the device
	Group    string   `json:"group,omitempty"` // device group
	Strategy string   `json:"strategy,omitempty"`
	Tags     []string `json:"tags,omitempty"`  // address book tags, merged across books
	Books    []string `json:"books,omitempty"` // address books listing the device
	Note     string   `json:"note,omitempty"`

	Presence Presence `json:"presence"`

	// HasPassword: some address book visible to the agent's account stores a
	// password or hash for this device. The secret itself never reaches here.
	HasPassword bool `json:"has_password,omitempty"`

	// Access is what the agent's panel account may do on the device, when
	// the panel reports it (rdpanel /auth/me/access). nil: not reported.
	Access *Access `json:"panel_access,omitempty"`

	Sources []string `json:"sources"` // providers that reported the device
}

// Access is the panel's decision for the agent's account on one device.
type Access struct {
	Cause string `json:"cause"` // admin, owner, rule, no_rules
	Rule  string `json:"rule,omitempty"`
	Role  string `json:"role,omitempty"`
	// Capabilities of the control role: keyboard_mouse, clipboard,
	// file_transfer, audio, tcp_tunneling, terminal, restart.
	Capabilities map[string]bool `json:"capabilities"`
	// WindowRequired: the panel lets the account connect only inside an
	// approved access window; WindowUntil is when the open one ends (nil:
	// none open).
	WindowRequired bool       `json:"window_required,omitempty"`
	WindowUntil    *time.Time `json:"window_until,omitempty"`
}

// WindowMargin: a window closer than this to its end counts as closed, so
// a connection does not start in the last seconds and get refused.
const WindowMargin = 30 * time.Second

// NeedsWindow reports whether connecting to d now needs a new access window.
func (d Device) NeedsWindow(now time.Time) bool {
	a := d.Access
	return a != nil && a.WindowRequired && (a.WindowUntil == nil || !a.WindowUntil.After(now.Add(WindowMargin)))
}

// Presence is what the inventory knows about a device being reachable.
type Presence struct {
	Known  bool       `json:"known"` // false: no provider could tell
	Online bool       `json:"online"`
	Since  *time.Time `json:"since,omitempty"` // when the current state began
	// LastSeen is the last time hbbs or a heartbeat saw the device.
	LastSeen *time.Time `json:"last_seen,omitempty"`
	LastIP   string     `json:"last_ip,omitempty"`
	// NotRegistered: the client heartbeats the panel but hbbs does not know
	// it, so a connection would fail although the machine is up.
	NotRegistered bool `json:"not_registered,omitempty"`
}

// Group is a device group as a provider defines it.
type Group struct {
	Name     string `json:"name"`
	Note     string `json:"note,omitempty"`
	Devices  int    `json:"devices"`
	Strategy string `json:"strategy,omitempty"`
	Source   string `json:"source"`
}

// Snapshot is one provider's report.
type Snapshot struct {
	Devices []Device
	Groups  []Group
}

// Provider reports devices from one source.
type Provider interface {
	// Name identifies the provider in Device.Sources, logs and errors.
	Name() string
	// Fetch reads the whole inventory visible to the provider's account.
	Fetch(ctx context.Context) (*Snapshot, error)
}

// osFamilies are rdpanel's rules (internal/store/admin_devices.go), in order:
// "macos" must win before "ios" matches inside it.
var osFamilies = []struct {
	family   string
	patterns []string
}{
	{OSWindows, []string{"windows"}},
	{OSMacOS, []string{"macos", "mac os", "darwin", "os x"}},
	{OSAndroid, []string{"android"}},
	{OSIOS, []string{"ios", "iphone", "ipad"}},
	{OSLinux, []string{"linux", "ubuntu", "debian", "fedora", "centos", "red hat", "arch", "manjaro", "opensuse",
		"alpine", "raspbian", "gentoo", "nixos"}},
}

// OSFamily classifies an OS string the way rdpanel does; "" stays unknown.
func OSFamily(os string) string {
	if os == "" {
		return ""
	}
	l := strings.ToLower(os)
	for _, f := range osFamilies {
		for _, p := range f.patterns {
			if strings.Contains(l, p) {
				return f.family
			}
		}
	}
	return OSOther
}

// Name is how a device is shown to the agent: alias, else hostname, else ID.
func (d *Device) Name() string {
	switch {
	case d.Alias != "":
		return d.Alias
	case d.Hostname != "":
		return d.Hostname
	}
	return d.ID
}

// addUnique appends the values of add missing from list, keeping order.
func addUnique(list []string, add ...string) []string {
	for _, v := range add {
		if v != "" && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}
