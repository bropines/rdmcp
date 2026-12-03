package inventory

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type fakeProvider struct {
	name  string
	snap  *Snapshot
	err   error
	calls atomic.Int32
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Fetch(context.Context) (*Snapshot, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return f.snap, nil
}

func TestMerge(t *testing.T) {
	a := &Snapshot{Devices: []Device{
		{ID: "2", Hostname: "pc2", OS: "Windows 10", Presence: Presence{Known: true, Online: true}},
		{ID: "1", Alias: "panel-alias", Tags: []string{"x"}},
	}}
	b := &Snapshot{Devices: []Device{
		{ID: "1", Alias: "book-alias", Hostname: "pc1", Tags: []string{"y", "x"}, HasPassword: true},
		{ID: "", Hostname: "dropped"},
	}}
	v := Merge([]string{"a", "b"}, []*Snapshot{a, b})
	if len(v.Devices) != 2 || v.Devices[0].ID != "1" {
		t.Fatalf("devices %+v", v.Devices)
	}
	d, _ := v.Device("1")
	if d.Alias != "panel-alias" || d.Hostname != "pc1" || !d.HasPassword {
		t.Errorf("scalar merge: %+v", d)
	}
	if len(d.Tags) != 2 || len(d.Sources) != 2 {
		t.Errorf("union: tags %v sources %v", d.Tags, d.Sources)
	}
	if d2, _ := v.Device("2"); d2.OSFamily != OSWindows {
		t.Errorf("os family %q", d2.OSFamily)
	}
}

func TestOSFamily(t *testing.T) {
	cases := map[string]string{
		"Windows 11 Pro": OSWindows, "macOS 14.2": OSMacOS, "Android 14": OSAndroid,
		"iOS 17": OSIOS, "linux / Ubuntu 24.04": OSLinux, "FreeBSD": OSOther, "": "",
	}
	for in, want := range cases {
		if got := OSFamily(in); got != want {
			t.Errorf("OSFamily(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInventoryCacheAndStale(t *testing.T) {
	ok := &fakeProvider{name: "ok", snap: &Snapshot{Devices: []Device{{ID: "1"}}}}
	flaky := &fakeProvider{name: "flaky", snap: &Snapshot{Devices: []Device{{ID: "2"}}}}
	inv := New(time.Minute, ok, flaky)
	now := time.Unix(1000, 0)
	inv.now = func() time.Time { return now }
	ctx := context.Background()

	v, err := inv.View(ctx)
	if err != nil || len(v.Devices) != 2 {
		t.Fatalf("first view: %v %v", v, err)
	}
	if _, err := inv.View(ctx); err != nil || ok.calls.Load() != 1 {
		t.Fatalf("cache not used: %d calls", ok.calls.Load())
	}

	flaky.err = errors.New("boom")
	now = now.Add(2 * time.Minute)
	v, err = inv.View(ctx)
	if err != nil || len(v.Devices) != 2 || len(v.Errors) != 1 || !v.Errors[0].Stale {
		t.Fatalf("stale fallback: %+v %v", v, err)
	}

	ok.err = errors.New("down")
	fresh := New(time.Minute, ok)
	if _, err := fresh.View(ctx); err == nil {
		t.Fatal("all providers failed without a previous view, but no error")
	}
	if _, err := New(time.Minute).View(ctx); !errors.Is(err, ErrNoProviders) {
		t.Fatalf("no providers: %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b  string
		v, mi int
	}{
		{"1.4.10", "1.4.9", 1, 0}, {"1.3.9", "1.4.0", -1, -1}, {"", "1.0", -1, -1},
		{"v1.4.3-beta", "1.4.3", 0, 0}, {"1.4", "1.4.0", 0, 0},
	} {
		if got := CompareVersions(c.a, c.b); got != c.v {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.v)
		}
		if got := CompareMinor(c.a, c.b); got != c.mi {
			t.Errorf("CompareMinor(%q,%q)=%d want %d", c.a, c.b, got, c.mi)
		}
	}
}
