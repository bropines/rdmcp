package server

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
)

func TestFactsCollect(t *testing.T) {
	fx := &fakeExec{output: func(d inventory.Device, cmd string) string {
		if !strings.Contains(cmd, "RDMCP-FACTS") && !strings.Contains(cmd, "EncodedCommand") {
			return "not the probe\n"
		}
		free := map[string]int{"100": 7, "200": 55}[d.ID]
		return fmt.Sprintf("RDMCP-FACTS-BEGIN\ndisk_free_pct=%d\nuser=u%s\nRDMCP-FACTS-END\n", free, d.ID)
	}}
	store, err := facts.Open(filepath.Join(t.TempDir(), "facts.json"))
	if err != nil {
		t.Fatal(err)
	}
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec, s.Facts, s.Resolver.Facts = fx, store, store.Get
		// Servers: the probe only.
		m, _ := s.Resolver.Matcher("group:Серверы")
		g, _ := policy.ParseGrants("runbook:facts")
		s.Policy.Rules = append(s.Policy.Rules, policy.Rule{Selector: "group:Серверы", Match: policy.MatcherFunc(m), Grants: g})
		s.Policy.MaxTargetsWithoutApproval = 5
	}, nil)

	_, snap := call(t, cs, "targets_resolve", map[string]any{"targets": []string{"id:100,200"}})
	txt, out := call(t, cs, "facts_collect", map[string]any{"snapshot_id": snap["snapshot_id"]})
	if out["state"] != "done" || !strings.Contains(txt, "2 ok") || !strings.Contains(txt, "| kassa-1 | 7 |") {
		t.Fatalf("facts_collect:\n%s", txt)
	}
	if store.Get("200")["user"] != "u200" {
		t.Fatalf("stored %v", store.Get("200"))
	}

	txt, _ = call(t, cs, "fleet_devices", map[string]any{"targets": "fact:disk_free_pct<10"})
	if !strings.Contains(txt, "kassa-1") || strings.Contains(txt, "srv") {
		t.Errorf("fact selector:\n%s", txt)
	}
	_, dev := call(t, cs, "device_get", map[string]any{"device": "srv"})
	if f, _ := dev["facts"].(map[string]any); f == nil || f["facts"].(map[string]any)["disk_free_pct"] != "55" {
		t.Errorf("device_get facts: %v", dev["facts"])
	}

	// runbook:facts does not allow arbitrary commands.
	if msg := callErr(t, cs, "fleet_exec", map[string]any{"device": "srv", "command": "id"}); !strings.Contains(msg, "none of the 1") {
		t.Errorf("exec on a facts-only device: %s", msg)
	}
}
