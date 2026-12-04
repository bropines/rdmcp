package rdpanel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Access windows: the fields reach the inventory, and window_until is moved
// onto our clock when the panel's runs an hour ahead.
func TestAccessWindows(t *testing.T) {
	ahead := time.Hour
	until := time.Now().Add(ahead + 10*time.Minute).UTC().Truncate(time.Second) // panel time
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/admin/auth/me/access", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(ahead).UTC().Format(http.TimeFormat))
		items := []map[string]any{
			{"id": 1, "rustdesk_id": "100", "online": true, "cause": "rule", "capabilities": map[string]bool{},
				"window_required": true, "window_until": until},
			{"id": 2, "rustdesk_id": "200", "online": true, "cause": "rule", "capabilities": map[string]bool{},
				"window_required": true, "window_until": nil},
			{"id": 3, "rustdesk_id": "300", "online": true, "cause": "rule", "capabilities": map[string]bool{}},
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items, "total": 3, "page": 1, "page_size": 500})
	})
	mux.HandleFunc("/api/v1/admin/auth/me", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"username": "agent", "role": "user",
			"is_service": true, "access_windows": true}, "api_token_scope": "connect", "access_windows_enforced": true})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p, err := New(srv.URL, testToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	byID := map[string]int{}
	for i, d := range snap.Devices {
		byID[d.ID] = i
	}
	open, closed, free := snap.Devices[byID["100"]], snap.Devices[byID["200"]], snap.Devices[byID["300"]]
	if open.Access.WindowUntil == nil || open.Access.WindowUntil.Sub(now) > 11*time.Minute || open.Access.WindowUntil.Sub(now) < 9*time.Minute {
		t.Fatalf("window_until on our clock: %v (now %v)", open.Access.WindowUntil, now)
	}
	if open.NeedsWindow(now) || !open.NeedsWindow(now.Add(10*time.Minute)) {
		t.Error("open window: needed now, or not needed near its end")
	}
	if !closed.NeedsWindow(now) || free.NeedsWindow(now) {
		t.Errorf("closed needs %v, free needs %v", closed.NeedsWindow(now), free.NeedsWindow(now))
	}
	me, err := p.Me(context.Background())
	if err != nil || !me.AccessWindows {
		t.Fatalf("me: %+v %v", me, err)
	}
}
