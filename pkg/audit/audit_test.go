package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWriteRedactsAndAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	exit := 0
	res := DeviceResult{Device: "123", Status: "ok", ExitCode: &exit}
	res.OutputDigest([]byte("secret output"))
	err = l.Write(Record{
		Tool: "fleet_exec", Decision: Allow, Targets: []string{"123"},
		Args: map[string]any{
			"command":      "echo rdp_abcdefghijkl",
			"password":     "hunter2",
			"has_password": true,
			"nested":       map[string]any{"api_key": "k", "list": []any{"Bearer abcdefghijklmnop"}},
			"hotplug":      "keep",
		},
		Error:   "login failed with token rdp_zzzzzzzzzzzz",
		Results: []DeviceResult{res},
	})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := l.Write(Record{Tool: "x"}); err != ErrClosed {
		t.Fatalf("write after close: %v", err)
	}

	raw, _ := os.ReadFile(path)
	s := string(raw)
	for _, leak := range []string{"hunter2", "rdp_abcdefghijkl", "rdp_zzzz", "abcdefghijklmnop", `"k"`, "secret output"} {
		if strings.Contains(s, leak) {
			t.Errorf("journal leaks %q: %s", leak, s)
		}
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Args["has_password"] != true || r.Args["hotplug"] != "keep" {
		t.Errorf("over-redacted: %v", r.Args)
	}
	if r.Results[0].OutputSHA == "" || r.Results[0].OutputLen != 13 {
		t.Errorf("digest: %+v", r.Results[0])
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path, Options{MaxBytes: 300, Keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	tick := time.Unix(0, 0)
	l.now = func() time.Time { tick = tick.Add(time.Second); return tick }
	for range 20 {
		if err := l.Write(Record{Tool: "fleet_summary", Decision: Allow, Reason: strings.Repeat("x", 100)}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	rotated, _ := filepath.Glob(filepath.Join(dir, "audit-*.jsonl"))
	if len(rotated) != 2 {
		t.Fatalf("%d rotated files, want 2", len(rotated))
	}
	if fi, _ := os.Stat(path); fi.Size() > 300 {
		t.Errorf("live file %d bytes", fi.Size())
	}
}

func TestConcurrentWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path, Options{})
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			if err := l.Write(Record{Tool: "t", Decision: Allow, Job: string(rune('a' + i%26))}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	l.Close()
	f, _ := os.Open(path)
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("torn line %q", sc.Text())
		}
		n++
	}
	if n != 50 {
		t.Fatalf("%d lines", n)
	}
}
