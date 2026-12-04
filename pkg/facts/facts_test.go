package facts

import (
	"encoding/base64"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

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
	c, _ := Command(inventory.OSWindows)
	enc := c[strings.LastIndex(c, " ")+1:]
	if strings.Contains(c, begin) {
		t.Fatal("marker visible in the typed Windows line")
	}
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	if string(utf16.Decode(u)) != windowsProbe {
		t.Fatal("encoded probe does not round-trip")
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
