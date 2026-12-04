package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShipper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var sent []map[string]any
	fail := false
	s := &Shipper{Path: path, Send: func(_ context.Context, recs []json.RawMessage) error {
		if fail {
			return errors.New("down")
		}
		for _, r := range recs {
			var m map[string]any
			json.Unmarshal(r, &m)
			sent = append(sent, m)
		}
		return nil
	}}
	write := func(tool string) {
		if err := l.Write(Record{Tool: tool, Decision: Allow}); err != nil {
			t.Fatal(err)
		}
	}
	write("a")
	write("b")
	if err := s.Once(context.Background()); err != nil || len(sent) != 2 {
		t.Fatalf("first: %v %d", err, len(sent))
	}
	if id, _ := sent[0]["event_id"].(string); len(id) != 32 || sent[0]["tool"] != "a" {
		t.Fatalf("record %v", sent[0])
	}
	// Nothing new: nothing sent. A failure keeps the records for later.
	s.Once(context.Background())
	write("c")
	fail = true
	if err := s.Once(context.Background()); err == nil {
		t.Fatal("want the send error")
	}
	fail = false
	s.Once(context.Background())
	if len(sent) != 3 || sent[2]["tool"] != "c" {
		t.Fatalf("after retry: %d", len(sent))
	}

	// Rotation: the tail of the old file, then the new one.
	write("d")
	l.mu.Lock()
	l.rotate()
	l.mu.Unlock()
	write("e")
	write("f")
	write("g")
	write("h")
	if err := s.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	var tools []string
	for _, m := range sent[3:] {
		tools = append(tools, m["tool"].(string))
	}
	if strings.Join(tools, "") != "defgh" {
		t.Fatalf("after rotation: %v", tools)
	}

	// A half-written line waits.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"tool":"partial"`)
	f.Close()
	n := len(sent)
	s.Once(context.Background())
	if len(sent) != n {
		t.Fatal("sent a partial line")
	}
}

func TestPrepareSplitsLargeRecords(t *testing.T) {
	r := Record{Time: time.Now(), Tool: "fleet_exec", Decision: Allow}
	for i := range 3000 {
		id := fmt.Sprintf("%09d", i)
		r.Targets = append(r.Targets, id)
		r.Results = append(r.Results, DeviceResult{Device: id, Status: "ok", OutputSHA: strings.Repeat("a", 64)})
	}
	line, _ := json.Marshal(r)
	recs, err := Prepare(line)
	if err != nil || len(recs) < 2 {
		t.Fatalf("%v, %d parts", err, len(recs))
	}
	seen := 0
	for i, rec := range recs {
		if len(rec) > 64<<10 {
			t.Fatalf("part %d is %d bytes", i, len(rec))
		}
		var m struct {
			EventID string         `json:"event_id"`
			Part    int            `json:"part"`
			Results []DeviceResult `json:"results"`
			Targets []string       `json:"targets"`
		}
		json.Unmarshal(rec, &m)
		if m.Part != i+1 || !strings.HasSuffix(m.EventID, fmt.Sprintf("-part%d", i+1)) || len(m.Targets) != len(m.Results) {
			t.Fatalf("part %d: %+v", i, m.EventID)
		}
		seen += len(m.Results)
	}
	if seen != 3000 {
		t.Fatalf("results %d", seen)
	}
}
