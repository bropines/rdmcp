package server

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/report"
)

// fakeExec "runs" commands: offline devices report offline, others echo.
type fakeExec struct {
	mu   sync.Mutex
	runs map[string]string // device ID → command
	// output, if set, is what a command prints.
	output func(d inventory.Device, cmd string) string
}

func (f *fakeExec) Exec(ctx context.Context, devs []inventory.Device, cmds []string, o connect.ExecOptions,
	onResult func(int, report.Item)) []report.Item {
	items := make([]report.Item, len(devs))
	for i, d := range devs {
		it := report.Item{ID: d.ID, Name: d.Name(), Status: "ok", Output: "ran " + cmds[i] + "\n"}
		if f.output != nil {
			it.Output = f.output(d, cmds[i])
		}
		if d.Presence.Known && !d.Presence.Online {
			it = report.Item{ID: d.ID, Name: d.Name(), Status: "offline", Severity: 2, Error: "the device is offline"}
		} else {
			f.mu.Lock()
			if f.runs == nil {
				f.runs = map[string]string{}
			}
			f.runs[d.ID] = cmds[i]
			f.mu.Unlock()
		}
		items[i] = it
		if onResult != nil {
			onResult(i, it)
		}
	}
	return items
}

func callErr(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !res.IsError {
		t.Fatalf("%s succeeded, want a refusal", name)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

func TestExecPolicyAndApproval(t *testing.T) {
	fx := &fakeExec{}
	cs, auditPath := dialWith(t, func(s *Server) { s.Exec = fx }, nil)

	// One device the policy allows: runs without approval.
	txt, out := call(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "windows": "hostname", "posix": "uname"})
	if out["state"] != "done" || fx.runs["100"] != "hostname" || !strings.Contains(txt, "1 devices: 1 ok") {
		t.Fatalf("single exec: %v %v\n%s", out, fx.runs, txt)
	}

	// A device no rule grants exec on.
	if msg := callErr(t, cs, "fleet_exec", map[string]any{"device": "srv", "command": "id"}); !strings.Contains(msg, "none of the 1") {
		t.Errorf("srv: %s", msg)
	}
	// No command for the device's OS.
	if msg := callErr(t, cs, "fleet_exec", map[string]any{"device": "srv", "windows": "dir"}); !strings.Contains(msg, "no command given for linux") {
		t.Errorf("no posix command: %s", msg)
	}
	// Several devices need a snapshot.
	if msg := callErr(t, cs, "fleet_exec", map[string]any{"command": "id"}); !strings.Contains(msg, "snapshot_id") {
		t.Errorf("no targets: %s", msg)
	}

	// Two devices > max 1: an approval, and this client cannot be asked.
	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест"}})
	msg := callErr(t, cs, "fleet_exec", map[string]any{"snapshot_id": snap["snapshot_id"], "command": "whoami"})
	if !strings.Contains(msg, "approval") || fx.runs["101"] != "" {
		t.Fatalf("approval: %s", msg)
	}

	raw, _ := os.ReadFile(auditPath)
	s := string(raw)
	for _, want := range []string{`"decision":"approval_required"`, `"decision":"deny"`, `"reason":"results"`, `"output_sha256"`, `"actor":"test"`} {
		if !strings.Contains(s, want) {
			t.Errorf("audit lacks %s:\n%s", want, s)
		}
	}
}

func TestExecApproved(t *testing.T) {
	fx := &fakeExec{}
	var asked string
	cs, auditPath := dialWith(t, func(s *Server) {
		s.Exec = fx
		s.Approver = func(_ context.Context, msg string) (string, error) { asked = msg; return "cli:operator", nil }
	}, nil)
	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест,Серверы"}})
	txt, out := call(t, cs, "fleet_exec", map[string]any{"snapshot_id": snap["snapshot_id"], "command": "whoami"})
	if !strings.Contains(asked, "2 device(s)") || !strings.Contains(asked, "whoami") {
		t.Errorf("approval message: %s", asked)
	}
	// kassa-1 ran, kassa-2 is offline, srv is refused by the policy.
	if fx.runs["100"] != "whoami" || fx.runs["200"] != "" || out["approved_by"] != "cli:operator" {
		t.Errorf("runs %v out %v", fx.runs, out)
	}
	if !strings.Contains(txt, "1 ok") || !strings.Contains(txt, "1 offline") || !strings.Contains(txt, "Skipped 1") {
		t.Errorf("reply:\n%s", txt)
	}
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), `"approved_by":"cli:operator"`) {
		t.Errorf("audit: %s", raw)
	}
}

func TestExecElicitation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer *mcp.ElicitResult
		ok     bool
	}{
		{"accept", &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}, true},
		{"unticked", &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": false}}, false},
		{"decline", &mcp.ElicitResult{Action: "decline"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := &fakeExec{}
			cs, _ := dialWith(t, func(s *Server) { s.Exec = fx }, &mcp.ClientOptions{
				ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					if !strings.Contains(r.Params.Message, "kassa-1") {
						return nil, errors.New("message lacks devices")
					}
					return tc.answer, nil
				}})
			_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест"}})
			args := map[string]any{"snapshot_id": snap["snapshot_id"], "command": "whoami", "wait_seconds": 5}
			if tc.ok {
				_, out := call(t, cs, "fleet_exec", args)
				if fx.runs["100"] != "whoami" || out["approved_by"] != "elicitation:test" {
					t.Fatalf("approved run: %v %v", fx.runs, out)
				}
				return
			}
			if msg := callErr(t, cs, "fleet_exec", args); !strings.Contains(msg, "not approved") || len(fx.runs) != 0 {
				t.Fatalf("refusal: %s %v", msg, fx.runs)
			}
		})
	}
}

// The request state of an approval works once, and only for the same call.
func TestExecApprovalBinding(t *testing.T) {
	fx := &fakeExec{}
	cs, _ := dialWith(t, func(s *Server) { s.Exec = fx }, &mcp.ClientOptions{
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return nil, errors.New("not used")
		}})
	ctx := context.Background()
	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест"}})
	args := map[string]any{"snapshot_id": snap["snapshot_id"], "command": "whoami"}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "fleet_exec", Arguments: args})
	if err != nil || !res.NeedsInput() || res.RequestState == "" || res.InputRequests["approve"] == nil {
		t.Fatalf("first call: %+v %v", res, err)
	}
	yes := mcp.InputResponseMap{"approve": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"approve": true}}}
	retry := func(a map[string]any, state string) *mcp.CallToolResult {
		r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "fleet_exec", Arguments: a, InputResponses: yes, RequestState: state})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	other := map[string]any{"snapshot_id": snap["snapshot_id"], "command": "rm -rf /"}
	if r := retry(other, res.RequestState); !r.IsError || len(fx.runs) != 0 {
		t.Fatalf("other arguments ran: %+v", r)
	}
	// The state was spent by the mismatched try; ask again and use it once.
	res, _ = cs.CallTool(ctx, &mcp.CallToolParams{Name: "fleet_exec", Arguments: args})
	if r := retry(args, res.RequestState); r.IsError || fx.runs["100"] != "whoami" {
		t.Fatalf("approved retry: %+v", r)
	}
	if r := retry(args, res.RequestState); !r.IsError {
		t.Fatal("request state replayed")
	}
	if r := retry(args, "forged"); !r.IsError {
		t.Fatal("forged state accepted")
	}
}
