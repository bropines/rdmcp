package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
)

func TestPoliteMode(t *testing.T) {
	fx := &fakeExec{output: func(d inventory.Device, cmd string) string {
		if strings.Contains(cmd, "GetLastInputInfo") {
			return "RDMCP-BUSY idle_s=30\r\n"
		}
		return "ran\n"
	}}
	asked := ""
	cs, _ := dialWith(t, func(s *Server) {
		fs, _ := facts.Open("")
		s.Exec, s.Facts = fx, fs
		s.Policy.Polite = 10 * time.Minute
		s.Approver = func(_ context.Context, msg string) (string, error) { asked = msg; return "cli:operator", nil }
	}, nil)
	txt, _ := call(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "command": "hostname"})
	if !strings.Contains(fx.runs["100"], "-lt 600") || !strings.Contains(txt, "1 busy") || !strings.Contains(txt, "30 s ago") {
		t.Fatalf("polite skip:\n%s\nran %q", txt, fx.runs["100"])
	}
	if asked != "" {
		t.Fatal("asked an approval without force")
	}
	// force runs the bare command, after a human approval.
	txt, _ = call(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "command": "hostname", "force": true})
	if fx.runs["100"] != "hostname" || !strings.Contains(txt, "1 ok") || !strings.Contains(asked, "polite mode") {
		t.Fatalf("force:\n%s\nran %q asked %q", txt, fx.runs["100"], asked)
	}
	// facts only read: never wrapped.
	call(t, cs, "facts_collect", map[string]any{"device": "kassa-1"})
	if strings.Contains(fx.runs["100"], "RDMCP-'+'BUSY") {
		t.Fatal("facts wrapped in polite mode")
	}
}
