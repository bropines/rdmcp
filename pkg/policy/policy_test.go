package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func group(name string) Matcher {
	return MatcherFunc(func(d *inventory.Device) bool { return d.Group == name })
}

func devs(group string, n int) []inventory.Device {
	out := make([]inventory.Device, n)
	for i := range out {
		out[i] = inventory.Device{ID: fmt.Sprintf("%s-%d", group, i), Group: group}
	}
	return out
}

func mustGrants(t *testing.T, s ...string) Grants {
	t.Helper()
	g, err := ParseGrants(s...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

type remoteFunc func(d *inventory.Device) (Grants, bool)

func (f remoteFunc) Grants(d *inventory.Device) (Grants, bool) { return f(d) }

func TestGrants(t *testing.T) {
	g := mustGrants(t, "exec")
	if !g.Has(Read) || !g.Has(Runbook) || g.Has(Write) || !g.RunbookAllowed("any") {
		t.Errorf("exec grants: %v", g.List())
	}
	rb := mustGrants(t, "runbook:clean-temp,runbook:restart-1c")
	if rb.Has(Exec) || !rb.RunbookAllowed("clean-temp") || rb.RunbookAllowed("format-disk") {
		t.Errorf("runbook grants: %v", rb.List())
	}
	if len(mustGrants(t, "all").List()) != len(Levels) {
		t.Error("all")
	}
	if _, err := ParseGrants("root"); err == nil {
		t.Error("unknown level accepted")
	}
}

func TestDecide(t *testing.T) {
	p := &Policy{Rules: []Rule{
		{Selector: "group:Тест", Match: group("Тест"), Grants: mustGrants(t, "exec,write")},
		{Selector: "group:Бух", Match: group("Бух"), Grants: mustGrants(t, "runbook:clean-temp"), AlwaysApprove: true},
	}}

	// Read is always allowed and never needs approval, even on 100 devices.
	d, err := p.Decide(Request{Level: Read, Devices: devs("Склад", 100)})
	if err != nil || len(d.Allowed) != 100 || d.NeedApproval {
		t.Fatalf("read: %+v %v", d, err)
	}

	// No rule: exec is refused.
	d, _ = p.Decide(Request{Level: Exec, Devices: devs("Склад", 2)})
	if len(d.Allowed) != 0 || len(d.Denied) != 2 || !strings.Contains(d.Denied[0].Reason, "read only") {
		t.Fatalf("unmatched exec: %+v", d)
	}

	// Small exec on the test group: allowed without approval.
	d, _ = p.Decide(Request{Level: Exec, Devices: devs("Тест", 3)})
	if len(d.Allowed) != 3 || d.NeedApproval {
		t.Fatalf("small exec: %+v", d)
	}

	// Mass exec: approval.
	d, _ = p.Decide(Request{Level: Exec, Devices: devs("Тест", 6)})
	if !d.NeedApproval || len(d.Why) != 1 {
		t.Fatalf("mass exec: %+v", d)
	}

	// Runbook-only group: the listed runbook passes but needs approval, exec is refused.
	d, _ = p.Decide(Request{Level: Runbook, Runbook: "clean-temp", Devices: devs("Бух", 1)})
	if len(d.Allowed) != 1 || !d.NeedApproval {
		t.Fatalf("runbook: %+v", d)
	}
	d, _ = p.Decide(Request{Level: Exec, Devices: devs("Бух", 1)})
	if len(d.Allowed) != 0 {
		t.Fatalf("exec on runbook group: %+v", d)
	}

	// Mixed targets: refused devices are listed, the rest go on.
	mixed := append(devs("Тест", 2), devs("Склад", 1)...)
	d, _ = p.Decide(Request{Level: Write, Devices: mixed})
	if len(d.Allowed) != 2 || len(d.Denied) != 1 {
		t.Fatalf("mixed: %+v", d)
	}

	// Dangerous always needs approval when granted.
	all := &Policy{Rules: []Rule{{Selector: "*", Match: MatcherFunc(func(*inventory.Device) bool { return true }),
		Grants: mustGrants(t, "all")}}}
	d, _ = all.Decide(Request{Level: Dangerous, Devices: devs("x", 1)})
	if !d.NeedApproval {
		t.Fatal("dangerous without approval")
	}

	if _, err := p.Decide(Request{Level: Exec}); err != ErrNoDevices {
		t.Fatalf("no devices: %v", err)
	}
}

func TestRemoteLayer(t *testing.T) {
	p := &Policy{
		Rules: []Rule{{Selector: "*", Match: MatcherFunc(func(*inventory.Device) bool { return true }),
			Grants: mustGrants(t, "all")}},
		Remote: remoteFunc(func(d *inventory.Device) (Grants, bool) {
			switch d.Group {
			case "Тест":
				g, _ := ParseGrants("exec")
				return g, true
			case "Склад":
				g, _ := ParseGrants()
				return g, true
			}
			return Grants{}, false
		}),
	}
	targets := append(append(devs("Тест", 1), devs("Склад", 1)...), devs("Чужие", 1)...)
	d, _ := p.Decide(Request{Level: Exec, Devices: targets})
	if len(d.Allowed) != 1 || d.Allowed[0] != "Тест-0" || len(d.Denied) != 2 {
		t.Fatalf("remote: %+v", d)
	}
	for _, den := range d.Denied {
		if !strings.Contains(den.Reason, "panel account") {
			t.Errorf("reason %q", den.Reason)
		}
	}
}

func TestPanelLayer(t *testing.T) {
	p := &Policy{
		Rules: []Rule{{Selector: "*", Match: MatcherFunc(func(*inventory.Device) bool { return true }),
			Grants: mustGrants(t, "all")}},
		Remote: PanelLayer{},
	}
	term := inventory.Device{ID: "1", Access: &inventory.Access{Capabilities: map[string]bool{"terminal": true}}}
	files := inventory.Device{ID: "2", Access: &inventory.Access{Capabilities: map[string]bool{"file_transfer": true}}}
	unknown := inventory.Device{ID: "3"}
	d, _ := p.Decide(Request{Level: Exec, Devices: []inventory.Device{term, files, unknown}})
	if len(d.Allowed) != 1 || d.Allowed[0] != "1" || len(d.Denied) != 2 {
		t.Fatalf("exec: %+v", d)
	}
	d, _ = p.Decide(Request{Level: Write, Devices: []inventory.Device{term, files}})
	if len(d.Allowed) != 1 || d.Allowed[0] != "2" {
		t.Fatalf("write: %+v", d)
	}
	if e := p.EffectiveFor(&term); len(e.Levels) != 4 || !e.Remote { // read, screen, runbook, exec
		t.Fatalf("effective %+v", e)
	}
	if e := p.EffectiveFor(&unknown); !e.RemoteDenied || len(e.Levels) != 0 {
		t.Fatalf("unknown effective %+v", e)
	}
}

func TestPanelRemoteView(t *testing.T) {
	d := inventory.Device{ID: "1", Access: &inventory.Access{Capabilities: map[string]bool{}}}
	g, _ := PanelLayer{}.Grants(&d)
	if !g.Has(Screen) {
		t.Fatal("listed device without remote_view: no screen")
	}
	d.Access.Capabilities["remote_view"] = false
	if g, _ = (PanelLayer{}).Grants(&d); g.Has(Screen) {
		t.Fatal("remote_view false still grants screen")
	}
}
