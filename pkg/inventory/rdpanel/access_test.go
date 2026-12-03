if d.Owner != "ivanov" {
		t.Errorf("owner %q", d.Owner)
	}
	package rdpanel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func accessPanel(t *testing.T, scope string, mints *atomic.Int32, ttl time.Duration) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/admin/auth/me/access", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		items := []map[string]any{
			{"id": 1, "rustdesk_id": "100", "alias": "kassa-1", "os": "Windows 11", "online": true,
				"device_group": map[string]any{"id": 1, "name": "Тест"}, "cause": "rule", "rule": "agents-test", "owner": map[string]any{"id": 5, "username": "ivanov"},
				"role": "agent-exec", "capabilities": map[string]bool{"terminal": true, "file_transfer": true},
				"tags": []string{"kassa"}, "books": []map[string]any{{"id": 7, "name": "Офис", "personal": false}},
				"password_available": true},
			{"id": 2, "rustdesk_id": "200", "hostname": "srv", "os": "linux", "online": false,
				"device_group": map[string]any{"id": 2, "name": "Серверы"}, "cause": "rule", "role": "agent-read",
				"capabilities": map[string]bool{"terminal": false}, "tags": []string{}, "books": []any{},
				"password_available": false},
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items, "total": 2, "page": 1, "page_size": 500})
	})
	mux.HandleFunc("/api/v1/admin/auth/client-token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if scope == "read" {
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "insufficient_scope", "message": "needs connect"}})
			return
		}
		var body struct {
			ExpiresIn int `json:"expires_in"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if body.ExpiresIn < 60 || body.ExpiresIn > 3600 {
			t.Errorf("expires_in %d", body.ExpiresIn)
		}
		n := mints.Add(1)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("jwt-%d", n), "token_type": "Bearer",
			"expires_at": time.Now().Add(ttl).UTC().Format(time.RFC3339), "username": "rdmcp-agent"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchAccess(t *testing.T) {
	var mints atomic.Int32
	srv := accessPanel(t, "connect", &mints, time.Hour)
	p, _ := New(srv.URL, testToken, nil)
	snap, err := p.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Devices) != 2 || len(snap.Groups) != 2 {
		t.Fatalf("snapshot %+v", snap)
	}
	d := snap.Devices[0]
	if d.Access == nil || d.Access.Role != "agent-exec" || d.Access.Rule != "agents-test" || !d.Access.Capabilities["terminal"] {
		t.Errorf("access %+v", d.Access)
	}
	if !d.HasPassword || d.Books[0] != "Офис" || d.Tags[0] != "kassa" || !d.Presence.Online || d.OSFamily != inventory.OSWindows {
		t.Errorf("device %+v", d)
	}
	if snap.Devices[1].Access.Capabilities["terminal"] {
		t.Error("read-only role got terminal")
	}
}

func TestClientToken(t *testing.T) {
	var mints atomic.Int32
	srv := accessPanel(t, "connect", &mints, time.Hour)
	p, _ := New(srv.URL, testToken, nil)
	ctx := context.Background()
	a, err := p.ClientToken(ctx)
	if err != nil || a.AccessToken != "jwt-1" || a.Username != "rdmcp-agent" {
		t.Fatalf("token %v %v", a, err)
	}
	b, _ := p.ClientToken(ctx)
	if b.AccessToken != "jwt-1" || mints.Load() != 1 {
		t.Fatal("fresh token not reused")
	}
	if s := fmt.Sprint(a); strings.Contains(s, "jwt-") {
		t.Fatalf("String leaks the token: %s", s)
	}

	// A token close to expiry is renewed.
	var short atomic.Int32
	srv2 := accessPanel(t, "connect", &short, 2*time.Minute)
	p2, _ := New(srv2.URL, testToken, nil)
	p2.ClientToken(ctx)
	if c, _ := p2.ClientToken(ctx); c.AccessToken != "jwt-2" {
		t.Fatalf("near-expiry token reused: %v", c)
	}

	var none atomic.Int32
	srv3 := accessPanel(t, "read", &none, time.Hour)
	p3, _ := New(srv3.URL, testToken, nil)
	if _, err := p3.ClientToken(ctx); err == nil || !strings.Contains(err.Error(), "scope connect") {
		t.Fatalf("read scope: %v", err)
	}
}
