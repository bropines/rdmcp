package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/testpeer"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/policy"
)

// File tools end to end against rdcli's fake peer.
func TestFilesEndToEnd(t *testing.T) {
	peer := testpeer.Start(t, testpeer.Options{PeerID: "100", Password: "pw",
		Files: map[string]string{"/home/alice/notes.txt": "привет\n", "/home/alice/bin.dat": "\x00\x01\x02"}})
	store := config.OpenMemory(&config.Config{
		Servers:       map[string]*config.Server{"test": {IDServer: peer.IDServer(), Key: peer.Key}},
		DefaultServer: "test",
	})
	conn := connect.New(store, "", nil, connect.Options{})
	conn.Client.Secrets = rdclient.StaticPassword("pw")
	t.Cleanup(func() { conn.Close() })
	outbox, inbox := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(outbox, "setup.ps1"), []byte("echo hi"), 0o600)

	cs, _ := dialWith(t, func(s *Server) {
		s.Exec, s.Files = conn, Files{Outbox: outbox, Inbox: inbox}
		g, _ := policy.ParseGrants("write")
		s.Policy.Rules[0].Grants = g
	}, nil)

	txt, _ := call(t, cs, "device_list_dir", map[string]any{"device": "kassa-1"})
	if !strings.Contains(txt, "/home/alice") || !strings.Contains(txt, "notes.txt") {
		t.Fatalf("list:\n%s", txt)
	}
	txt, _ = call(t, cs, "device_read_file", map[string]any{"device": "kassa-1", "path": "/home/alice/notes.txt"})
	if !strings.Contains(txt, "привет") {
		t.Fatalf("read:\n%s", txt)
	}
	txt, _ = call(t, cs, "device_read_file", map[string]any{"device": "kassa-1", "path": "/home/alice/bin.dat"})
	if !strings.Contains(txt, "binary") {
		t.Fatalf("binary:\n%s", txt)
	}

	txt, _ = call(t, cs, "fleet_push", map[string]any{"device": "kassa-1", "local_path": "setup.ps1", "remote_path": "/home/alice/setup.ps1"})
	if b, ok := peer.FS.File("/home/alice/setup.ps1"); !ok || string(b) != "echo hi" || !strings.Contains(txt, "1 ok") {
		t.Fatalf("push:\n%s", txt)
	}
	call(t, cs, "fleet_push", map[string]any{"device": "kassa-1", "content": "x=1\n", "remote_path": "/home/alice/app.ini"})
	if b, _ := peer.FS.File("/home/alice/app.ini"); string(b) != "x=1\n" {
		t.Fatalf("push content: %q", b)
	}
	if msg := callErr(t, cs, "fleet_push", map[string]any{"device": "kassa-1", "local_path": "../../etc/passwd", "remote_path": "/tmp/x"}); !strings.Contains(msg, "outbox") {
		t.Errorf("escape from the outbox: %s", msg)
	}

	txt, _ = call(t, cs, "fleet_pull", map[string]any{"device": "kassa-1", "remote_path": "/home/alice/notes.txt"})
	if !strings.Contains(txt, "1 ok") {
		t.Fatalf("pull:\n%s", txt)
	}
	got, _ := filepath.Glob(filepath.Join(inbox, "*", "100", "notes.txt"))
	if len(got) != 1 {
		t.Fatalf("pulled files %v", got)
	}
}
