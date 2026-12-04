package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/policy"
)

func TestMaintenanceWindow(t *testing.T) {
	msk := time.FixedZone("MSK", 3*3600)
	w, _ := policy.ParseWindows("Mon-Fri 20:00-07:00", msk)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, msk) // Friday noon: closed
	for _, deny := range []bool{false, true} {
		fx := &fakeExec{}
		asked := ""
		cs, _ := dialWith(t, func(s *Server) {
			fs, _ := facts.Open("")
			s.Exec, s.Facts = fx, fs
			s.Policy.Maintenance, s.Policy.OutsideDeny = w, deny
			s.Now = func() time.Time { return now }
			s.Approver = func(_ context.Context, msg string) (string, error) { asked = msg; return "cli:operator", nil }
		}, nil)
		if !deny {
			call(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "command": "hostname"})
			if !strings.Contains(asked, "outside the maintenance window (Mon-Fri 20:00-07:00)") || fx.runs["100"] != "hostname" {
				t.Fatalf("approve outside: asked %q ran %q", asked, fx.runs["100"])
			}
		} else {
			msg := callErr(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "command": "hostname"})
			if !strings.Contains(msg, "changes are refused") || fx.runs["100"] != "" {
				t.Fatalf("deny outside: %s", msg)
			}
		}
		// Reading is never held back.
		asked = ""
		call(t, cs, "facts_collect", map[string]any{"device": "kassa-1"})
		if asked != "" {
			t.Errorf("facts asked an approval: %q", asked)
		}
	}
	// Inside the window nothing extra is asked.
	fx := &fakeExec{}
	asked := ""
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec = fx
		s.Policy.Maintenance, s.Policy.OutsideDeny = w, true
		s.Now = func() time.Time { return now.Add(9 * time.Hour) } // 21:00
		s.Approver = func(_ context.Context, msg string) (string, error) { asked = msg; return "x", nil }
	}, nil)
	call(t, cs, "fleet_exec", map[string]any{"device": "kassa-1", "command": "hostname"})
	if asked != "" || fx.runs["100"] != "hostname" {
		t.Fatalf("inside: asked %q ran %q", asked, fx.runs["100"])
	}
}
