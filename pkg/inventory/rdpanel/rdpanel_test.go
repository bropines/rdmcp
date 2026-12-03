package rdpanel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

const testToken = "rdp_test_token"

// fakePanel serves the admin API endpoints the provider reads.
func fakePanel(t *testing.T, admin bool) *httptest.Server {
	t.Helper()
	devices := []map[string]any{}
	for i := range 3 {
		devices = append(devices, map[string]any{
			"rustdesk_id": strconv.Itoa(100 + i), "hostname": "pc" + strconv.Itoa(i),
			"os": "Windows 11 Pro", "os_family": "windows", "os_username": "user",
			"client_version": "1.4.3", "online": i == 0,
			"device_group": map[string]any{"id": 1, "name": "Бухгалтерия"},
			"last_seen_ip": "10.0.0." + strconv.Itoa(i),
		})
	}
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "unauthorized", "message": "no"}})
				return
			}
			if r.Method != http.MethodGet {
				t.Errorf("provider sent %s %s", r.Method, r.URL.Path)
			}
			h(w, r)
		}
	}
	// pageOf serves items in pages of page_size, like the panel.
	pageOf := func(w http.ResponseWriter, r *http.Request, items []map[string]any) {
		pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if size == 0 || size > 500 {
			t.Errorf("page_size %d", size)
		}
		size = 2 // force paging in tests
		lo := min((pg-1)*size, len(items))
		hi := min(lo+size, len(items))
		json.NewEncoder(w).Encode(map[string]any{"items": items[lo:hi], "total": len(items), "page": pg, "page_size": size})
	}
	mux.HandleFunc("/api/v1/admin/devices", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, devices) }))
	mux.HandleFunc("/api/v1/admin/device-groups", auth(func(w http.ResponseWriter, r *http.Request) {
		if !admin {
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "forbidden", "message": "administrator role required"}})
			return
		}
		pageOf(w, r, []map[string]any{{"id": 1, "name": "Бухгалтерия", "device_count": 3}})
	}))
	mux.HandleFunc("/api/v1/admin/address-books", auth(func(w http.ResponseWriter, r *http.Request) {
		pageOf(w, r, []map[string]any{
			{"id": 7, "name": "Офис", "entry_count": 2, "has_default_password": true},
			{"id": 8, "name": "Пустая", "entry_count": 0},
		})
	}))
	mux.HandleFunc("/api/v1/admin/address-books/7/entries", auth(func(w http.ResponseWriter, r *http.Request) {
		pageOf(w, r, []map[string]any{
			{"rustdesk_id": "100", "alias": "reception", "tags": []string{"kassa"}, "has_password": false},
			{"rustdesk_id": "999", "alias": "home-nas", "platform": "Linux", "tags": []string{"nas"}},
		})
	}))
	mux.HandleFunc("/api/v1/admin/address-books/8/entries", func(w http.ResponseWriter, r *http.Request) {
		t.Error("an empty book was listed")
	})
	mux.HandleFunc("/api/v1/admin/auth/me", auth(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"username": "rdmcp-agent", "role": "user"},
			"csrf_token": "x", "api_token_scope": "read"})
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetch(t *testing.T) {
	for _, admin := range []bool{true, false} {
		srv := fakePanel(t, admin)
		p, err := New(srv.URL+"/", testToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		p.Admin = true
		inv := inventory.New(time.Minute, p)
		v, err := inv.View(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Devices) != 4 {
			t.Fatalf("admin=%v: %d devices, want 4 (3 panel + 1 book-only)", admin, len(v.Devices))
		}
		if admin != (len(v.Groups) == 1) {
			t.Errorf("admin=%v: groups %v", admin, v.Groups)
		}
		d, _ := v.Device("100")
		if !d.Presence.Known || !d.Presence.Online || d.Group != "Бухгалтерия" || d.OSFamily != inventory.OSWindows {
			t.Errorf("device 100: %+v", d)
		}
		if d.Alias != "reception" || len(d.Tags) != 1 || d.Tags[0] != "kassa" || !d.HasPassword {
			t.Errorf("book data not merged into 100: %+v", d)
		}
		if d.Presence.LastIP != "10.0.0.0" {
			t.Errorf("last ip %q", d.Presence.LastIP)
		}
		nas, _ := v.Device("999")
		if nas.Presence.Known || nas.OSFamily != inventory.OSLinux {
			t.Errorf("book-only device: %+v", nas)
		}
	}
}

func TestMe(t *testing.T) {
	srv := fakePanel(t, false)
	p, _ := New(srv.URL, testToken, nil)
	me, err := p.Me(context.Background())
	if err != nil || me.Username != "rdmcp-agent" || me.Scope != "read" {
		t.Fatalf("me %+v, %v", me, err)
	}
}

func TestBadToken(t *testing.T) {
	srv := fakePanel(t, true)
	p, _ := New(srv.URL, "rdp_wrong", nil)
	p.Admin = true
	_, err := p.Fetch(context.Background())
	if !isStatus(err, http.StatusUnauthorized) {
		t.Fatalf("err %v, want 401", err)
	}
	if got := err.Error(); contains(got, "rdp_wrong") {
		t.Fatalf("error leaks the token: %s", got)
	}
}

func TestNewValidates(t *testing.T) {
	for _, u := range []string{"", "ftp://x", "panel.example", "http://"} {
		if _, err := New(u, testToken, nil); err == nil {
			t.Errorf("New(%q) accepted", u)
		}
	}
	if _, err := New("https://panel.example", "", nil); err == nil {
		t.Error("empty token accepted")
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
