package policy

import "github.com/bropines/rdmcp/pkg/inventory"

// PanelLayer is the Remote layer built from what the panel reports for the
// agent's account (inventory.Device.Access, from rdpanel /auth/me/access).
//
// The panel sees connection types, not what happens inside the encrypted
// session, so its grants are classes: a device listed at all grants read;
// a remote session, which every listed device allows, grants screen; the
// role's terminal grants exec (and runbooks); file_transfer grants
// write; tcp_tunneling grants forward; restart grants dangerous. Finer
// splits (a runbook or any command, reading or writing a file) are the local
// policy's. A device the panel did not report is denied.
type PanelLayer struct{}

// Grants implements Remote.
func (PanelLayer) Grants(d *inventory.Device) (Grants, bool) {
	if d.Access == nil {
		return Grants{}, false
	}
	g := Grants{levels: map[Level]bool{Read: true, Screen: true}}
	c := d.Access.Capabilities
	// me/access is computed for the remote desktop session, which no role
	// can forbid today (rdpanel, 04.12.2026). A future remote_view flag set
	// to false takes screen away.
	if v, ok := c["remote_view"]; ok && !v {
		delete(g.levels, Screen)
	}
	if c["terminal"] {
		g.levels[Exec] = true
	}
	if c["file_transfer"] {
		g.levels[Write] = true
	}
	if c["tcp_tunneling"] {
		g.levels[Forward] = true
	}
	if c["restart"] {
		g.levels[Dangerous] = true
	}
	return g, true
}
