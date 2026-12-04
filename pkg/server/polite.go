package server

import (
	"fmt"

	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/polite"
	"github.com/bropines/rdmcp/pkg/report"
)

// politeWrap guards a device's command with polite mode's idle check when
// the policy asks for it on the device.
func (s *Server) politeWrap(a action, d *inventory.Device, cmd string) string {
	if a.noPolite || a.force {
		return cmd
	}
	idle := s.Policy.PoliteFor(d)
	if idle <= 0 {
		return cmd
	}
	w, _ := polite.Wrap(d.OSFamily, cmd, idle)
	return w
}

// forceWhy is the approval reason when force overrides polite mode on any
// of the devices.
func (a action) forceWhy(p *policy.Policy, devs []inventory.Device) []string {
	if !a.force || a.noPolite {
		return nil
	}
	for i := range devs {
		if p.PoliteFor(&devs[i]) > 0 {
			return []string{"force: runs even if a person is using the device (polite mode is on)"}
		}
	}
	return nil
}

// markBusy turns the output of a polite-mode skip into status busy.
func markBusy(items []report.Item) []report.Item {
	for i := range items {
		it := &items[i]
		if n, ok := polite.Busy(it.Output); ok {
			it.Status, it.Severity, it.ExitCode, it.Output = polite.Status, 2, nil, ""
			it.Error = fmt.Sprintf("skipped: a person used the device %s ago (polite mode); retry later or pass force", fmtIdle(n))
		}
	}
	return items
}

func fmtIdle(secs int) string {
	if secs < 120 {
		return fmt.Sprintf("%d s", secs)
	}
	return fmt.Sprintf("%d min", secs/60)
}
