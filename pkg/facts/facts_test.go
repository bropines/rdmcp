package facts

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func TestParse(t *testing.T) {
	// A Windows console screen: prompt, echo of the typed line, output.
	out := "PS C:\\> powershell -NoProfile -EncodedCommand JABFAHIA...\r\n" +
		"RDMCP-FACTS-BEGIN\r\nos_version=Microsoft Windows 11 Pro 10.0.26100\r\nuptime_hours=49\r\n" +
		"disk_free_pct=7\r\nuser=\r\npending_reboot=True\r\nnot a fact\r\nRDMCP-FACTS-END\r\nPS C:\\> exit\r\n"
	m := Parse(out)
	if m["disk_free_pct"] != "7" || m["pending_reboot"] != "true" || m["os_version"] != "Microsoft Windows 11 Pro 10.0.26100" {
		t.Fatalf("facts %v", m)
	}
	if _, ok := m["user"]; ok || len(m) != 4 {
		t.Fatalf("facts %v", m)
	}
	if Parse("no markers here\n") != nil || Parse("echo RDMCP-FACTS-BEGIN x\nRDMCP-FACTS-END\n") != nil {
		t.Fatal("parsed output without a marker line")
	}
}

func TestCommand(t *testing.T) {
	if _, ok := Command(inventory.OSAndroid); ok {
		t.Fatal("android probe")
	}
	// The typed Windows script never holds a whole marker: a console echo
	// of it cannot be taken for the probe's output.
	c, _ := Command(inventory.OSWindows)
	if strings.Contains(c, begin) || strings.Contains(c, end) || !strings.Contains(c, "'RDMCP-FACTS-'+'BEGIN'") {
		t.Fatal("windows probe markers")
	}
	if p, _ := Command(inventory.OSLinux); !strings.HasPrefix(p, "echo "+begin) {
		t.Fatal("posix probe")
	}
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "facts.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	if err := s.Put(at, map[string]map[string]string{"100": {"disk_free_pct": "7"}}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := s2.Entry("100")
	if !ok || e.Facts["disk_free_pct"] != "7" || !e.At.Equal(at) || s2.Get("nope") != nil {
		t.Fatalf("reloaded %+v", e)
	}
}
