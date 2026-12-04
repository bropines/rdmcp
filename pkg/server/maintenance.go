package server

import (
	"fmt"

	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
)

// maintenance applies the maintenance windows to a changing action: devices
// whose window is closed and refuse changes outside it are dropped (with a
// denial); for the others a closed window adds an approval reason.
func (s *Server) maintenance(a action, devs []inventory.Device, cmds []string) ([]inventory.Device, []string, []policy.Denial, []string) {
	if !a.changes {
		return devs, cmds, nil, nil
	}
	now := s.now()
	var keepD []inventory.Device
	var keepC []string
	var denied []policy.Denial
	var closed []string
	for i := range devs {
		w, deny := s.Policy.MaintenanceFor(&devs[i])
		if w.Open(now) {
			keepD, keepC = append(keepD, devs[i]), append(keepC, cmds[i])
			continue
		}
		if deny {
			denied = append(denied, policy.Denial{Device: devs[i].ID,
				Reason: fmt.Sprintf("outside the maintenance window (%s): changes are refused", w.Text)})
			continue
		}
		keepD, keepC = append(keepD, devs[i]), append(keepC, cmds[i])
		if len(closed) == 0 || closed[len(closed)-1] != w.Text {
			closed = append(closed, w.Text)
		}
	}
	var why []string
	for _, t := range closed {
		why = append(why, fmt.Sprintf("outside the maintenance window (%s)", t))
	}
	return keepD, keepC, denied, why
}
