package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
)

func TestWatch(t *testing.T) {
	var posted map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &posted)
	}))
	defer hook.Close()

	fx := &fakeExec{output: func(d inventory.Device, cmd string) string {
		return "RDMCP-FACTS-BEGIN\ndisk_free_pct=5\nuptime_hours=10\npending_reboot=false\nRDMCP-FACTS-END\n"
	}}
	dir := t.TempDir()
	var srv *Server
	cs, auditPath := dialWith(t, func(s *Server) {
		store, _ := facts.Open("")
		s.Exec, s.Facts, s.Resolver.Facts, s.WatchDir = fx, store, store.Get, dir
		srv = s
	}, nil)

	if txt, _ := call(t, cs, "watch_report", map[string]any{}); !strings.Contains(txt, "no watch report yet") {
		t.Fatalf("before: %s", txt)
	}
	rep, err := srv.RunWatch(context.Background(), Watch{Dir: dir, Webhook: hook.URL})
	if err != nil {
		t.Fatal(err)
	}
	// kassa-1 is online and gets probed; the offline one is skipped.
	if rep.Probed != 1 || fx.runs["100"] == "" || fx.runs["101"] != "" {
		t.Fatalf("probed %d, runs %v", rep.Probed, fx.runs)
	}
	var disk WatchHit
	for _, h := range rep.Hits {
		if strings.HasPrefix(h.Name, "disk") {
			disk = h
		}
	}
	if len(disk.Devices) != 1 || disk.Devices[0] != "kassa-1" {
		t.Fatalf("disk check: %+v", disk)
	}
	if posted["event"] != "rdmcp.watch" || !strings.Contains(posted["text"].(string), "kassa-1") {
		t.Fatalf("webhook: %v", posted)
	}
	if _, err := os.Stat(filepath.Join(dir, "latest.md")); err != nil {
		t.Fatal(err)
	}
	if txt, _ := call(t, cs, "watch_report", map[string]any{}); !strings.Contains(txt, "disk almost full") || !strings.Contains(txt, "kassa-1") {
		t.Fatalf("report: %s", txt)
	}
	raw, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(raw), `"actor":"rdmcp watch"`) {
		t.Errorf("audit: %s", raw)
	}
}

// A scheduled watch cannot ask for an access window: devices without one
// are skipped as no_window.
func TestWatchSkipsNoWindow(t *testing.T) {
	fx, wp := &fakeExec{}, &windowProvider{}
	var srv *Server
	dialWith(t, func(s *Server) {
		store, _ := facts.Open("")
		s.Exec, s.Facts, s.Resolver.Facts, s.Inventory = fx, store, store.Get, inventory.New(time.Minute, wp)
		srv = s
	}, nil)
	rep, err := srv.RunWatch(context.Background(), Watch{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fx.runs) != 0 || rep.Probed != 0 || len(rep.Unreached) != 1 || !strings.HasSuffix(rep.Unreached[0], ": no_window") {
		t.Fatalf("runs %v, report %+v", fx.runs, rep)
	}
	wp.open(time.Hour)
	srv.Inventory.Refresh(context.Background())
	if rep, err = srv.RunWatch(context.Background(), Watch{}); err != nil || fx.runs["100"] == "" {
		t.Fatalf("inside a window: %+v %v", rep, err)
	}
}
