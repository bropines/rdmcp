package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/inventory/rdpanel"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/targets"
)

// fakeApprovals keeps approvals the way RD Panel does.
type fakeApprovals struct {
	mu   sync.Mutex
	n    int
	byID map[string]*rdpanel.Approval
	now  func() time.Time
	last string
}

const agentID = 7 // the account rdmcp's token belongs to

func newFakeApprovals() *fakeApprovals {
	return &fakeApprovals{byID: map[string]*rdpanel.Approval{}, now: time.Now}
}

func panelErr(status int, code string) error {
	return &rdpanel.StatusError{Status: status, Code: code}
}

func (f *fakeApprovals) CreateApproval(_ context.Context, r rdpanel.ApprovalRequest) (*rdpanel.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.TargetsSHA256 != rdpanel.TargetsSHA256(r.Targets) || len(r.ArgsSHA256) != 64 {
		return nil, panelErr(400, "validation")
	}
	f.n++
	a := &rdpanel.Approval{ID: fmt.Sprintf("apr_%032d", f.n), Status: "pending", Summary: r.Summary, Level: r.Level,
		Targets: r.Targets, TargetsSHA256: r.TargetsSHA256, ArgsSHA256: r.ArgsSHA256, Why: r.Why,
		Requester: &rdpanel.Ref{ID: agentID, Name: "rdmcp-agent"}, ExpiresAt: f.now().Add(time.Duration(r.TTLSeconds) * time.Second)}
	a.URL = "https://panel.test/approvals?approval=" + a.ID
	f.byID[a.ID], f.last = a, a.ID
	c := *a
	return &c, nil
}

func (f *fakeApprovals) status(a *rdpanel.Approval) string {
	if (a.Status == "pending" || a.Status == "approved") && f.now().After(a.ExpiresAt) {
		return "expired"
	}
	return a.Status
}

func (f *fakeApprovals) GetApproval(_ context.Context, id string) (*rdpanel.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.byID[id]
	if !ok {
		return nil, panelErr(404, "not_found")
	}
	c := *a
	c.Status = f.status(a)
	return &c, nil
}

func (f *fakeApprovals) ConsumeApproval(_ context.Context, id, args, targets string) (*rdpanel.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.byID[id]
	if !ok {
		return nil, panelErr(404, "not_found")
	}
	switch f.status(a) {
	case "pending":
		return nil, panelErr(409, rdpanel.CodeApprovalPending)
	case "denied":
		return nil, panelErr(409, rdpanel.CodeApprovalDenied)
	case "expired":
		return nil, panelErr(409, rdpanel.CodeApprovalExpired)
	case "consumed":
		return nil, panelErr(409, rdpanel.CodeApprovalConsumed)
	}
	if args != a.ArgsSHA256 || targets != a.TargetsSHA256 {
		return nil, panelErr(422, rdpanel.CodeApprovalMismatch)
	}
	a.Status = "consumed"
	c := *a
	return &c, nil
}

// decide is a person deciding in the panel's UI.
func (f *fakeApprovals) decide(id string, approve bool, by rdpanel.Ref) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.byID[id]
	a.Status = "denied"
	if approve {
		a.Status = "approved"
	}
	a.DecidedBy = &by
}

var admin = rdpanel.Ref{ID: 1, Name: "anna"}

func panelSetup(t *testing.T) (*fakeApprovals, *fakeExec, *mcp.ClientSession, map[string]any, string) {
	t.Helper()
	fa, fx := newFakeApprovals(), &fakeExec{}
	cs, auditPath := dialWith(t, func(s *Server) { s.Exec, s.PanelApprovals = fx, fa }, nil)
	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест"}})
	args := map[string]any{"snapshot_id": snap["snapshot_id"], "command": "whoami", "wait_seconds": 5}
	return fa, fx, cs, args, auditPath
}

func TestPanelApproval(t *testing.T) {
	fa, fx, cs, args, auditPath := panelSetup(t)
	txt, _ := call(t, cs, "fleet_exec", args)
	if !strings.Contains(txt, "approve this in RD Panel") || !strings.Contains(txt, "https://panel.test/approvals?approval=") || len(fx.runs) != 0 {
		t.Fatalf("first call: %s, runs %v", txt, fx.runs)
	}
	fa.decide(fa.last, true, admin)
	_, out := call(t, cs, "fleet_exec", args)
	if fx.runs["100"] != "whoami" || out["approved_by"] != "panel:anna" {
		t.Fatalf("approved: runs %v out %v", fx.runs, out)
	}
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), "asked in RD Panel: apr_") || !strings.Contains(string(raw), `"approved_by":"panel:anna"`) {
		t.Errorf("audit: %s", raw)
	}

	// Repeated consume: the same call again does not run on the old
	// approval; it asks anew.
	delete(fx.runs, "100")
	first := fa.last
	txt, _ = call(t, cs, "fleet_exec", args)
	if fa.last == first || len(fx.runs) != 0 || !strings.Contains(txt, "approve this in RD Panel") {
		t.Fatalf("repeat: %s runs %v", txt, fx.runs)
	}
	if _, err := fa.ConsumeApproval(context.Background(), first, "", ""); !rdpanel.IsCode(err, rdpanel.CodeApprovalConsumed) {
		t.Fatalf("second consume: %v", err)
	}
}

func TestPanelApprovalDenied(t *testing.T) {
	fa, fx, cs, args, _ := panelSetup(t)
	call(t, cs, "fleet_exec", args)
	fa.decide(fa.last, false, admin)
	if msg := callErr(t, cs, "fleet_exec", args); !strings.Contains(msg, "denied in the panel (anna") || len(fx.runs) != 0 {
		t.Fatalf("denied: %s", msg)
	}
}

func TestPanelApprovalExpired(t *testing.T) {
	fa, fx, cs, args, _ := panelSetup(t)
	call(t, cs, "fleet_exec", args)
	fa.decide(fa.last, true, admin)
	fa.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if msg := callErr(t, cs, "fleet_exec", args); !strings.Contains(msg, "expired") || len(fx.runs) != 0 {
		t.Fatalf("expired: %s", msg)
	}
}

func TestPanelSelfApproval(t *testing.T) {
	fa, fx, cs, args, _ := panelSetup(t)
	call(t, cs, "fleet_exec", args)
	// The panel refuses this; rdmcp refuses it too.
	fa.decide(fa.last, true, rdpanel.Ref{ID: agentID, Name: "rdmcp-agent"})
	if msg := callErr(t, cs, "fleet_exec", args); !strings.Contains(msg, "decided by the account that asked") || len(fx.runs) != 0 {
		t.Fatalf("self: %s", msg)
	}
}

// The device set changed after the approval was given (same arguments, a
// device dropped): the panel refuses the hashes and the approval stays
// usable for the original set.
func TestPanelApprovalDeviceSetChanged(t *testing.T) {
	fa := newFakeApprovals()
	s := &Server{PanelApprovals: fa, ApprovalMode: ApprovePanel}
	a := approval{summary: "exec: whoami", level: policy.Exec, devices: []string{"a", "b"}, ids: []string{"100", "101"},
		argsKey: strings.Repeat("ab", 32)}
	ctx := context.Background()
	if _, ask, err := s.approve(ctx, nil, a); err != nil || ask == nil {
		t.Fatalf("ask: %v", err)
	}
	fa.decide(fa.last, true, admin)
	swapped := a
	swapped.ids = []string{"100", "666"}
	if _, _, err := s.approve(ctx, nil, swapped); err == nil || !strings.Contains(err.Error(), "another device set") {
		t.Fatalf("swapped: %v", err)
	}
	if by, _, err := s.approve(ctx, nil, a); err != nil || by != "panel:anna" {
		t.Fatalf("original set: %q %v", by, err)
	}
}

func TestPanelApprovalPending(t *testing.T) {
	panelWait, panelPoll = 50*time.Millisecond, 10*time.Millisecond
	defer func() { panelWait, panelPoll = 25*time.Second, 2*time.Second }()
	_, fx, cs, args, _ := panelSetup(t)
	call(t, cs, "fleet_exec", args)
	txt, _ := call(t, cs, "fleet_exec", args)
	if !strings.Contains(txt, "Still waiting") || len(fx.runs) != 0 {
		t.Fatalf("pending: %s", txt)
	}
}

// A request asked before a restart is picked up after it, not asked again.
func TestPanelApprovalSurvivesRestart(t *testing.T) {
	fa, fx := newFakeApprovals(), &fakeExec{}
	pending := filepath.Join(t.TempDir(), "panel-approvals.json")
	snaps := &targets.Snapshots{}
	tweak := func(s *Server) { s.Exec, s.PanelApprovals, s.PanelPendingPath, s.Snapshots = fx, fa, pending, snaps }
	cs, _ := dialWith(t, tweak, nil)
	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест"}})
	args := map[string]any{"snapshot_id": snap["snapshot_id"], "command": "whoami", "wait_seconds": 5}
	call(t, cs, "fleet_exec", args)
	first := fa.last
	if _, err := os.Stat(pending); err != nil {
		t.Fatalf("pending file: %v", err)
	}

	cs2, _ := dialWith(t, tweak, nil) // "restarted"
	fa.decide(first, true, admin)
	_, out := call(t, cs2, "fleet_exec", args)
	if fa.last != first || fx.runs["100"] != "whoami" || out["approved_by"] != "panel:anna" {
		t.Fatalf("after restart: asked %s (first %s), runs %v, out %v", fa.last, first, fx.runs, out)
	}
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("pending file left after use: %v", err)
	}
}

// RD Panel parses the summary for display: keep its first line stable
// ("An AI agent asks to run on N device(s), access level L:"), and tell
// the panel when it changes.
func TestApprovalSummaryFormat(t *testing.T) {
	a := approval{summary: "exec: whoami", level: policy.Exec, devices: []string{"kassa-1", "kassa-2"}, why: []string{"r1"}}
	want := "An AI agent asks to run on 2 device(s), access level exec:\n\n  exec: whoami\n\nDevices: kassa-1, kassa-2\nApproval needed because: r1"
	if got := a.message(); got != want {
		t.Fatalf("summary format changed:\n%s", got)
	}
}
