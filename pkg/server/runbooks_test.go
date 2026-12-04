package server

import (
	"context"
	"strings"
	"testing"

	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/runbook"
)

func TestRunbooks(t *testing.T) {
	rbs, err := runbook.Load("")
	if err != nil {
		t.Fatal(err)
	}
	fx := &fakeExec{}
	asked := ""
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec, s.Runbooks = fx, rbs
		g, _ := policy.ParseGrants("runbook:clean-temp", "runbook:reboot")
		s.Policy.Rules[0].Grants = g
		s.Approver = func(_ context.Context, msg string) (string, error) { asked = msg; return "cli:operator", nil }
	}, nil)

	txt, _ := call(t, cs, "runbook_list", map[string]any{})
	if !strings.Contains(txt, "clean-temp") || !strings.Contains(txt, "days: int, default 7") {
		t.Fatalf("list:\n%s", txt)
	}
	txt, _ = call(t, cs, "runbook_run", map[string]any{"name": "clean-temp", "device": "kassa-1", "params": map[string]any{"days": 3}})
	if !strings.HasPrefix(fx.runs["100"], "$p_days='3'\n") || !strings.Contains(txt, "1 ok") || asked != "" {
		t.Fatalf("clean-temp:\n%s\nran %q", txt, fx.runs["100"])
	}
	if msg := callErr(t, cs, "runbook_run", map[string]any{"name": "clean-temp", "device": "kassa-1", "params": map[string]any{"days": "x; rm"}}); !strings.Contains(msg, "whole number") {
		t.Errorf("bad param: %s", msg)
	}
	// Not granted: a runbook grant is not exec.
	if msg := callErr(t, cs, "runbook_run", map[string]any{"name": "service-restart", "device": "kassa-1", "params": map[string]any{"name": "Spooler"}}); !strings.Contains(msg, `does not allow runbook "service-restart"`) {
		t.Errorf("ungranted: %s", msg)
	}
	if msg := callErr(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "command": "hostname"}); !strings.Contains(msg, "does not grant exec") {
		t.Errorf("exec with runbook grants: %s", msg)
	}
	// Dangerous: always approved by a human, even on one device.
	txt, _ = call(t, cs, "runbook_run", map[string]any{"name": "reboot", "device": "kassa-1"})
	if !strings.Contains(asked, "marked dangerous") || !strings.Contains(fx.runs["100"], "shutdown.exe /r") {
		t.Fatalf("reboot:\n%s\nasked %q", txt, asked)
	}
}
