package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/testpeer"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/policy"
)

// fleet_exec end to end: the panel inventory, the policy, an approval, and
// commands run through rdcli on a fake RustDesk server.
func TestExecEndToEnd(t *testing.T) {
	peer := testpeer.Start(t, testpeer.Options{PeerID: "100", Password: "pw", Devices: []string{"200"}, OfflineIDs: []string{"101"}})
	store := config.OpenMemory(&config.Config{
		Servers:       map[string]*config.Server{"test": {IDServer: peer.IDServer(), Key: peer.Key}},
		DefaultServer: "test",
	})
	conn := connect.New(store, "", nil, connect.Options{})
	conn.Client.Secrets = rdclient.StaticPassword("pw")
	t.Cleanup(func() { conn.Close() })

	cs, auditPath := dialWith(t, func(s *Server) {
		s.Exec = conn
		s.Approver = func(context.Context, string) (string, error) { return "test:operator", nil }
	}, nil)
	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест,Серверы"}})
	txt, out := call(t, cs, "fleet_exec", map[string]any{"snapshot_id": snap["snapshot_id"], "command": "echo hello", "wait_seconds": 30})
	if out["state"] != "done" {
		t.Fatalf("not done:\n%s", txt)
	}
	// kassa-1 runs, kassa-2 is offline (not dialled), srv has no exec grant.
	for _, want := range []string{"1 ok", "1 offline", "Skipped 1", "hello"} {
		if !strings.Contains(txt, want) {
			t.Errorf("reply lacks %q:\n%s", want, txt)
		}
	}
	for _, id := range peer.DialedIDs {
		if id == "101" || id == "200" {
			t.Errorf("dialled %s", id)
		}
	}
	if len(peer.Commands) != 1 || peer.Commands[0] != "echo hello" {
		t.Errorf("commands on the device: %q", peer.Commands)
	}

	_, res := call(t, cs, "job_results", map[string]any{"job_id": out["job_id"], "device": "kassa-1"})
	if res["output"] != "hello\n" {
		t.Errorf("kassa-1 output %q", res["output"])
	}
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), `"approved_by":"test:operator"`) || !strings.Contains(string(raw), `"status":"offline"`) {
		t.Errorf("audit:\n%s", raw)
	}
}

func TestScreenshotEndToEnd(t *testing.T) {
	peer := testpeer.Start(t, testpeer.Options{PeerID: "100", Password: "pw"})
	store := config.OpenMemory(&config.Config{
		Servers:       map[string]*config.Server{"test": {IDServer: peer.IDServer(), Key: peer.Key}},
		DefaultServer: "test",
	})
	conn := connect.New(store, "", nil, connect.Options{})
	conn.Client.Secrets = rdclient.StaticPassword("pw")
	t.Cleanup(func() { conn.Close() })

	// exec does not include screen.
	cs, _ := dialWith(t, func(s *Server) { s.Exec = conn }, nil)
	if msg := callErr(t, cs, "device_screenshot", map[string]any{"device": "kassa-1"}); !strings.Contains(msg, "none of the 1") {
		t.Fatalf("without screen: %s", msg)
	}

	cs, auditPath := dialWith(t, func(s *Server) {
		s.Exec = conn
		g, _ := policy.ParseGrants("screen")
		s.Policy.Rules[0].Grants = g
	}, nil)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "device_screenshot", Arguments: map[string]any{"device": "kassa-1"}})
	if err != nil || res.IsError {
		t.Fatalf("screenshot: %v %+v", err, res)
	}
	img, ok := res.Content[1].(*mcp.ImageContent)
	if !ok || img.MIMEType != "image/png" || string(img.Data[1:4]) != "PNG" {
		t.Fatalf("content %+v", res.Content)
	}
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), `"level":"screen"`) || !strings.Contains(string(raw), `"output_sha256"`) {
		t.Errorf("audit:\n%s", raw)
	}
}

func TestFleetScreenshotEndToEnd(t *testing.T) {
	peer := testpeer.Start(t, testpeer.Options{PeerID: "100", Password: "pw"})
	store := config.OpenMemory(&config.Config{
		Servers:       map[string]*config.Server{"test": {IDServer: peer.IDServer(), Key: peer.Key}},
		DefaultServer: "test",
	})
	conn := connect.New(store, "", nil, connect.Options{})
	conn.Client.Secrets = rdclient.StaticPassword("pw")
	t.Cleanup(func() { conn.Close() })
	inbox := t.TempDir()
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec, s.Files = conn, Files{Inbox: inbox}
		g, _ := policy.ParseGrants("screen")
		s.Policy.Rules[0].Grants = g
	}, nil)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "fleet_screenshot", Arguments: map[string]any{"device": "kassa-1"}})
	if err != nil || res.IsError {
		t.Fatalf("fleet_screenshot: %v %+v", err, res)
	}
	files, _ := filepath.Glob(filepath.Join(inbox, "*-screens", "100.png"))
	if len(files) != 1 {
		t.Fatalf("saved: %v", files)
	}
	var img *mcp.ImageContent
	for _, c := range res.Content {
		if i, ok := c.(*mcp.ImageContent); ok {
			img = i
		}
	}
	if img == nil || img.MIMEType != "image/jpeg" {
		t.Fatalf("content %+v", res.Content)
	}
}
