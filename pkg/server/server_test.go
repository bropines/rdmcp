package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/inventory/rdpanel"
	"github.com/bropines/rdmcp/pkg/jobs"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/targets"
)

func fakePanel(t *testing.T) string {
	old := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	devices := []map[string]any{
		{"rustdesk_id": "100", "alias": "kassa-1", "os": "Windows 11", "client_version": "1.4.3", "online": true,
			"device_group": map[string]any{"name": "Тест"}},
		{"rustdesk_id": "101", "alias": "kassa-2", "os": "Windows 10", "client_version": "1.3.9", "online": false,
			"last_seen_at": old, "device_group": map[string]any{"name": "Тест"}},
		{"rustdesk_id": "200", "hostname": "srv", "os": "linux / Debian", "client_version": "1.4.3", "online": true,
			"device_group": map[string]any{"name": "Серверы"}},
	}
	page := func(w http.ResponseWriter, items any, n int) {
		json.NewEncoder(w).Encode(map[string]any{"items": items, "total": n, "page": 1, "page_size": 500})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/admin/devices", func(w http.ResponseWriter, r *http.Request) { page(w, devices, len(devices)) })
	mux.HandleFunc("/api/v1/admin/device-groups", func(w http.ResponseWriter, r *http.Request) { page(w, []any{}, 0) })
	mux.HandleFunc("/api/v1/admin/address-books", func(w http.ResponseWriter, r *http.Request) {
		page(w, []map[string]any{{"id": 1, "name": "Офис", "entry_count": 1}}, 1)
	})
	mux.HandleFunc("/api/v1/admin/address-books/1/entries", func(w http.ResponseWriter, r *http.Request) {
		page(w, []map[string]any{{"rustdesk_id": "100", "tags": []string{"kassa"}, "has_password": true}}, 1)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func dial(t *testing.T) (*mcp.ClientSession, string) { return dialWith(t, nil, nil) }

func dialWith(t *testing.T, tweak func(*Server), copts *mcp.ClientOptions) (*mcp.ClientSession, string) {
	t.Helper()
	p, err := rdpanel.New(fakePanel(t), "rdp_test", nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Admin = true
	res := &targets.Resolver{}
	m, _ := res.Matcher("group:Тест")
	g, _ := policy.ParseGrants("exec")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.Open(auditPath, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	s := &Server{
		Version: "test", Inventory: inventory.New(time.Minute, p), Resolver: res, Snapshots: &targets.Snapshots{},
		Policy: &policy.Policy{MaxTargetsWithoutApproval: 1,
			Rules: []policy.Rule{{Selector: "group:Тест", Match: policy.MatcherFunc(m), Grants: g}}},
		Audit: al, Jobs: &jobs.Manager{},
	}
	if tweak != nil {
		tweak(s)
	}
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := s.MCP().Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, copts).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, auditPath
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, map[string]any) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var txt strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			txt.WriteString(tc.Text)
		}
	}
	if res.IsError {
		t.Fatalf("%s failed: %s", name, txt.String())
	}
	var out map[string]any
	b, _ := json.Marshal(res.StructuredContent)
	json.Unmarshal(b, &out)
	return txt.String(), out
}

func TestReadTools(t *testing.T) {
	cs, auditPath := dial(t)

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range tools.Tools {
		names[tl.Name] = true
	}
	for _, want := range []string{"fleet_summary", "fleet_devices", "device_get", "targets_resolve", "job_results"} {
		if !names[want] {
			t.Errorf("tool %s missing", want)
		}
	}

	txt, _ := call(t, cs, "fleet_summary", nil)
	for _, want := range []string{"3 devices: 2 online, 1 offline", "offline more than 7 days: 1 (kassa-2)",
		"RustDesk older than 1.4.3: 1", "no stored password"} {
		if !strings.Contains(txt, want) {
			t.Errorf("summary lacks %q:\n%s", want, txt)
		}
	}

	txt, out := call(t, cs, "fleet_devices", map[string]any{"targets": "tag:kassa"})
	if out["total"].(float64) != 1 || !strings.Contains(txt, "kassa-1") {
		t.Errorf("devices: %v\n%s", out, txt)
	}

	_, out = call(t, cs, "device_get", map[string]any{"device": "KASSA-1"})
	access := out["access"].(map[string]any)
	if fmt.Sprint(access["levels"]) != "[read runbook exec]" {
		t.Errorf("access %v", access)
	}

	_, out = call(t, cs, "targets_resolve", map[string]any{"targets": []string{"group:Тест"}})
	if out["snapshot_id"] == "" || len(out["device_ids"].([]any)) != 2 || out["approval"] == nil {
		t.Errorf("resolve %v", out)
	}
	if out["allowed_by_level"].(map[string]any)["exec"].(float64) != 2 {
		t.Errorf("allowed %v", out["allowed_by_level"])
	}

	raw, _ := os.ReadFile(auditPath)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d audit lines, want 4:\n%s", len(lines), raw)
	}
	if !strings.Contains(lines[3], `"tool":"targets_resolve"`) || !strings.Contains(lines[3], `"snapshot":"s-`) {
		t.Errorf("last audit line %s", lines[3])
	}
}

func TestDeviceAmbiguousAndMissing(t *testing.T) {
	cs, _ := dial(t)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "device_get",
		Arguments: map[string]any{"device": "nope"}})
	if err != nil || !res.IsError {
		t.Fatalf("missing device: %v %+v", err, res)
	}
}
