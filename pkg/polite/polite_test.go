package polite

import (
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func TestWrap(t *testing.T) {
	w, ok := Wrap(inventory.OSWindows, "Get-Date -f '%Y'", 10*time.Minute)
	if !ok || !strings.Contains(w, "-lt 600") || !strings.Contains(w, "Get-Date -f '%Y'") || strings.Contains(w, marker) {
		t.Fatalf("windows:\n%s", w)
	}
	if !strings.Contains(w, "% 4294967296") {
		t.Fatalf("windows modulo:\n%s", w)
	}
	m, ok := Wrap(inventory.OSMacOS, "hostname", time.Minute)
	if !ok || !strings.Contains(m, "-lt 60 ]") || strings.Contains(m, marker) {
		t.Fatalf("mac:\n%s", m)
	}
	if c, ok := Wrap(inventory.OSLinux, "hostname", time.Minute); ok || c != "hostname" {
		t.Fatal("linux wrapped")
	}
}

func TestBusy(t *testing.T) {
	if n, ok := Busy("RDMCP-BUSY idle_s=42\r\n"); !ok || n != 42 {
		t.Fatalf("busy %d %v", n, ok)
	}
	for _, out := range []string{"", "hello", "RDMCP-BUSY idle_s=4\nmore output", "echo RDMCP-BUSY idle_s=4"} {
		if _, ok := Busy(out); ok {
			t.Errorf("busy on %q", out)
		}
	}
}
