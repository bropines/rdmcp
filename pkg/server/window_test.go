package server

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// windowProvider is one device behind RD Panel access windows.
type windowProvider struct {
	mu      sync.Mutex
	until   *time.Time
	fetches int
}

func (p *windowProvider) Name() string { return "rdpanel" }

func (p *windowProvider) Fetch(context.Context) (*inventory.Snapshot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fetches++
	d := inventory.Device{ID: "100", Alias: "kassa-1", Group: "Тест", OSFamily: inventory.OSWindows,
		Presence: inventory.Presence{Known: true, Online: true},
		Access:   &inventory.Access{Cause: "rule", Capabilities: map[string]bool{"terminal": true}, WindowRequired: true, WindowUntil: p.until}}
	return &inventory.Snapshot{Devices: []inventory.Device{d}}, nil
}

func (p *windowProvider) open(d time.Duration) {
	p.mu.Lock()
	t := time.Now().Add(d)
	p.until = &t
	p.mu.Unlock()
}

// No window open: the call goes to an approval in the panel (not the
// synchronous Approver, which cannot open a window), and the consume opens
// one; with a window open it runs without asking.
func TestAccessWindowNeedsPanelApproval(t *testing.T) {
	fa, fx, wp := newFakeApprovals(), &fakeExec{}, &windowProvider{}
	asked := 0
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec, s.PanelApprovals, s.Inventory = fx, fa, inventory.New(time.Minute, wp)
		s.Approver = func(context.Context, string) (string, error) { asked++; return "sync", nil }
	}, nil)
	args := map[string]any{"device": "100", "command": "whoami", "wait_seconds": 5}
	txt, _ := call(t, cs, "fleet_exec", args)
	if !strings.Contains(txt, "approve this in RD Panel") || len(fx.runs) != 0 || asked != 0 {
		t.Fatalf("first call: %s runs %v asked %d", txt, fx.runs, asked)
	}
	if a := fa.byID[fa.last]; !strings.Contains(strings.Join(a.Why, " "), "access window") {
		t.Errorf("why: %v", a.Why)
	}
	fa.decide(fa.last, true, admin)
	wp.open(15 * time.Minute) // what the consume does in the panel
	before := wp.fetches
	_, out := call(t, cs, "fleet_exec", args)
	if fx.runs["100"] != "whoami" || out["approved_by"] != "panel:anna" || wp.fetches == before {
		t.Fatalf("approved: runs %v out %v fetches %d→%d", fx.runs, out, before, wp.fetches)
	}
	delete(fx.runs, "100")
	first := fa.last
	_, out = call(t, cs, "fleet_exec", args)
	if fx.runs["100"] != "whoami" || fa.last != first || out["approved_by"] != nil {
		t.Fatalf("inside the window: runs %v, asked again %v, out %v", fx.runs, fa.last != first, out)
	}
}

func TestAccessWindowWithoutPanel(t *testing.T) {
	fx, wp := &fakeExec{}, &windowProvider{}
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec, s.Inventory = fx, inventory.New(time.Minute, wp)
		s.Approver = func(context.Context, string) (string, error) { return "sync", nil }
	}, nil)
	msg := callErr(t, cs, "fleet_exec", map[string]any{"device": "100", "command": "whoami", "wait_seconds": 5})
	if !strings.Contains(msg, "access window") || len(fx.runs) != 0 {
		t.Fatalf("%s runs %v", msg, fx.runs)
	}
}
