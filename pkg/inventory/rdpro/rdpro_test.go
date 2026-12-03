package rdpro

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

const testToken = "pro_test_token"

func fakePro(t *testing.T, groupsAllowed bool) *httptest.Server {
	t.Helper()
	var devices []map[string]any
	for i := range 150 { // two pages of 100
		devices = append(devices, map[string]any{
			"id": strconv.Itoa(1000 + i), "guid": fmt.Sprintf("g%d", i),
			"info":              map[string]any{"os": "linux / Ubuntu 24.04", "username": "u", "device_name": fmt.Sprintf("host%d", i)},
			"user_name":         "admin",
			"device_group_name": "Склад",
			"last_online":       "2026-12-01T10:20:30.123456",
		})
	}
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{"error": "Invalid token"})
				return
			}
			if r.Method != http.MethodGet {
				t.Errorf("provider sent %s", r.Method)
			}
			h(w, r)
		}
	}
	pageOf := func(w http.ResponseWriter, r *http.Request, items []map[string]any) {
		cur, _ := strconv.Atoi(r.URL.Query().Get("current"))
		size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		lo := min((cur-1)*size, len(items))
		hi := min(lo+size, len(items))
		json.NewEncoder(w).Encode(map[string]any{"data": items[lo:hi], "total": len(items)})
	}
	mux.HandleFunc("/api/devices", auth(func(w http.ResponseWriter, r *http.Request) { pageOf(w, r, devices) }))
	mux.HandleFunc("/api/device-groups", auth(func(w http.ResponseWriter, r *http.Request) {
		if !groupsAllowed {
			json.NewEncoder(w).Encode(map[string]string{"error": "No permission"})
			return
		}
		pageOf(w, r, []map[string]any{{"guid": "dg1", "name": "Склад"}})
	}))
	mux.HandleFunc("/api/ab/shared/profiles", auth(func(w http.ResponseWriter, r *http.Request) {
		pageOf(w, r, []map[string]any{{"guid": "ab1", "name": "Офис"}})
	}))
	mux.HandleFunc("/api/ab/peers", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ab") != "ab1" {
			t.Errorf("peers of book %q", r.URL.Query().Get("ab"))
		}
		pageOf(w, r, []map[string]any{
			{"id": "1000", "alias": "склад-1", "tags": []string{"scan"}, "password": "s3cret-should-vanish"},
			{"id": "1001", "hash": ""},
		})
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetch(t *testing.T) {
	for _, groups := range []bool{true, false} {
		srv := fakePro(t, groups)
		p, err := New(srv.URL+"/api", testToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		v, err := inventory.New(time.Minute, p).View(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Devices) != 150 {
			t.Fatalf("%d devices, want 150", len(v.Devices))
		}
		if groups != (len(v.Groups) == 1 && v.Groups[0].Devices == 150) {
			t.Errorf("groups=%v: %+v", groups, v.Groups)
		}
		d, _ := v.Device("1000")
		if d.Hostname != "host0" || d.OSFamily != inventory.OSLinux || d.Group != "Склад" || d.Owner != "admin" {
			t.Errorf("device: %+v", d)
		}
		if d.Alias != "склад-1" || !d.HasPassword || len(d.Tags) != 1 {
			t.Errorf("book data: %+v", d)
		}
		if d.Presence.Known || d.Presence.LastSeen == nil || d.Presence.LastSeen.Hour() != 10 {
			t.Errorf("presence: %+v", d.Presence)
		}
		if d2, _ := v.Device("1001"); d2.HasPassword {
			t.Error("empty hash counted as a password")
		}
		b, _ := json.Marshal(v)
		if strings.Contains(string(b), "s3cret") {
			t.Fatal("a password reached the view")
		}
	}
}

func TestErrors(t *testing.T) {
	srv := fakePro(t, true)
	p, _ := New(srv.URL, "wrong", nil)
	_, err := p.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("err %v", err)
	}
}

func TestParseLastOnline(t *testing.T) {
	for _, s := range []string{"2026-12-01T10:20:30", "2026-12-01T10:20:30.5", "2026-12-01T10:20:30Z"} {
		if tm, ok := parseLastOnline(s); !ok || tm.Minute() != 20 {
			t.Errorf("%q → %v %v", s, tm, ok)
		}
	}
	if _, ok := parseLastOnline("garbage"); ok {
		t.Error("garbage parsed")
	}
}
