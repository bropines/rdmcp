package targets

import (
	"errors"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func view() *inventory.View {
	seen := time.Now().Add(-10 * 24 * time.Hour)
	return inventory.Merge([]string{"t"}, []*inventory.Snapshot{{Devices: []inventory.Device{
		{ID: "100", Alias: "kassa-1", OS: "Windows 11", Group: "Бухгалтерия", Strategy: "Unattended",
			Owner: "ivanov", Tags: []string{"kassa"}, ClientVersion: "1.4.3",
			Presence: inventory.Presence{Known: true, Online: true}},
		{ID: "101", Alias: "kassa-2", OS: "Windows 10", Group: "Бухгалтерия", Tags: []string{"kassa"},
			ClientVersion: "1.3.9", Presence: inventory.Presence{Known: true, Online: false, LastSeen: &seen}},
		{ID: "200", Hostname: "build-srv", OS: "linux / Ubuntu 24.04", Group: "Серверы",
			Presence: inventory.Presence{Known: true, Online: true}},
		{ID: "300", Alias: "phone", OS: "Android 14"},
	}}})
}

func ids(s *Selection) []string {
	out := make([]string, len(s.Devices))
	for i, d := range s.Devices {
		out[i] = d.ID
	}
	return out
}

func TestSelect(t *testing.T) {
	facts := map[string]map[string]string{
		"100": {"disk_free_pct": "7", "os_build": "22631"},
		"200": {"disk_free_pct": "40"},
	}
	r := &Resolver{Facts: func(id string) map[string]string { return facts[id] }}
	v := view()
	cases := []struct {
		sel  []string
		want []string
	}{
		{[]string{"group:Бухгалтерия online"}, []string{"100"}},
		{[]string{"tag:kassa"}, []string{"100", "101"}},
		{[]string{"os:windows -id:101"}, []string{"100"}},
		{[]string{"os:android", "host:build-*"}, []string{"200", "300"}},
		{[]string{"strategy:unattended"}, []string{"100"}},
		{[]string{"owner:iva*"}, []string{"100"}},
		{[]string{"fact:disk_free_pct<10"}, []string{"100"}},
		{[]string{"fact:os_build"}, []string{"100"}},
		{[]string{"version:<1.4"}, []string{"101"}},
		{[]string{"seen:>7d"}, []string{"101"}},
		{[]string{"all"}, []string{"100", "101", "200", "300"}},
	}
	for _, c := range cases {
		s, err := r.Select(v, c.sel...)
		if err != nil {
			t.Errorf("%v: %v", c.sel, err)
			continue
		}
		if got := ids(s); !equal(got, c.want) {
			t.Errorf("%v → %v, want %v", c.sel, got, c.want)
		}
	}
	if _, err := r.Select(v, " "); !errors.Is(err, ErrEmptySelector) {
		t.Errorf("empty selector: %v", err)
	}
	if _, err := r.Select(v, "bogus:x"); err == nil {
		t.Error("unknown key accepted")
	}
}

func TestMatchFact(t *testing.T) {
	f := map[string]string{"av": "Windows Defender", "n": "5"}
	for expr, want := range map[string]bool{
		"av=*defender*": true, "av!=*kaspersky*": true, "n>=5": true, "n>5": false, "n!=5": false,
		"missing=1": false, "av": true, "none": false,
	} {
		got, err := matchFact(f, expr)
		if err != nil || got != want {
			t.Errorf("%q → %v %v, want %v", expr, got, err, want)
		}
	}
	if _, err := matchFact(f, "av<3"); err == nil {
		t.Error("text compared with <")
	}
}

func TestSnapshots(t *testing.T) {
	now := time.Unix(1000, 0)
	s := &Snapshots{TTL: time.Minute, Now: func() time.Time { return now }}
	sel, _ := (&Resolver{}).Select(view(), "tag:kassa")
	snap := s.Put(sel)
	if len(snap.IDs) != 2 || snap.Hash != TargetsHash([]string{"101", "100"}) {
		t.Fatalf("snapshot %+v", snap)
	}
	if got, err := s.Get(snap.ID); err != nil || got != snap {
		t.Fatalf("get: %v", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := s.Get(snap.ID); !errors.Is(err, ErrSnapshotUnknown) {
		t.Fatalf("expired snapshot: %v", err)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
