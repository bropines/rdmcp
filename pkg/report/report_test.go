package report

import (
	"fmt"
	"strings"
	"testing"
)

func ip(n int) *int { return &n }

func TestBuildClusters(t *testing.T) {
	var items []Item
	for i := range 40 {
		name := fmt.Sprintf("pc%02d", i)
		items = append(items, Item{ID: fmt.Sprint(100 + i), Name: name, Status: "ok", ExitCode: ip(0),
			Output: "Hello from " + name + "\r\nversion 1.2   \n", Mask: []string{name}})
	}
	items = append(items,
		Item{ID: "900", Name: "odd", Status: "exit_nonzero", Severity: 1, ExitCode: ip(2), Output: "boom"},
		Item{ID: "901", Name: "gone", Status: "offline", Severity: 3, Error: "the device is offline"},
		Item{ID: "902", Name: "gone2", Status: "offline", Severity: 3, Error: "the device is offline"},
		Item{ID: "903", Name: "quiet", Status: "ok"},
	)
	r := Build(items, Options{})
	if r.Tally() != "44 devices: 41 ok · 1 exit_nonzero · 2 offline" {
		t.Errorf("tally %q", r.Tally())
	}
	if len(r.Clusters) != 3 || len(r.Clusters[0].Devices) != 40 {
		t.Fatalf("clusters %+v", r.Clusters)
	}
	if !strings.Contains(r.Clusters[0].Output, "{device}") {
		t.Errorf("sample not masked: %q", r.Clusters[0].Output)
	}
	if r.Rows[0].Severity != 3 {
		t.Errorf("problems not first: %+v", r.Rows[0])
	}
	if len(r.Failed) != 3 {
		t.Errorf("failed %v", r.Failed)
	}
	txt := r.Text()
	for _, want := range []string{"Output 1 of 3: 40 device(s)", "| odd | exit_nonzero | 2 |", "boom"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q:\n%s", want, txt)
		}
	}
}

func TestBudget(t *testing.T) {
	big := strings.Repeat("я", 5000) // 10000 bytes
	var items []Item
	for i := range 5 {
		items = append(items, Item{ID: fmt.Sprint(i), Status: "ok", Output: fmt.Sprintf("%d %s", i, big)})
	}
	r := Build(items, Options{Budget: 6000, PerCluster: 4000})
	if !r.Clusters[0].Cut || len(r.Clusters[0].Output) > 4000 {
		t.Errorf("first cluster not cut: %d", len(r.Clusters[0].Output))
	}
	omitted := 0
	for _, c := range r.Clusters {
		if c.Omitted {
			omitted++
		}
		if !strings.HasPrefix(c.Output, "") || strings.ContainsRune(c.Output, '\uFFFD') {
			t.Error("cut inside a rune")
		}
	}
	if omitted < 3 {
		t.Errorf("%d omitted, want ≥3", omitted)
	}
}

func TestReplaceFold(t *testing.T) {
	if got := replaceFold("PC1 says pc1", "pc1", "X"); got != "X says X" {
		t.Errorf("%q", got)
	}
}

// A device alone in its cluster shows what it printed: `hostname` on one
// machine must answer with the name, not "{device}".
func TestSingleDeviceNotMasked(t *testing.T) {
	r := Build([]Item{{ID: "1", Name: "neuron", Status: "ok", Output: "neuron\r\n", Mask: []string{"neuron"}}}, Options{})
	if len(r.Clusters) != 1 || r.Clusters[0].Output != "neuron" {
		t.Fatalf("clusters %+v", r.Clusters)
	}
}
