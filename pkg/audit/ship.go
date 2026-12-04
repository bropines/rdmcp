package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Shipper copies the journal to a remote store (RD Panel's /audit/external)
// by following the file: what it sent is remembered as an offset in a state
// file, so nothing is lost across restarts and nothing is held in memory.
// Each record gets an event_id derived from its line, so a record sent twice
// (a crash between sending and saving the offset) is dropped by the store.
type Shipper struct {
	Path  string // the journal
	State string // where the offset is kept (default Path + ".shipped")
	// Send delivers up to MaxBatch records; an error leaves them for the
	// next round. A *RetryError asks to wait before the next round.
	Send   func(ctx context.Context, records []json.RawMessage) error
	Every  time.Duration // default 10 s
	Logger *slog.Logger
}

// RetryError asks the shipper to wait before trying again (a 429).
type RetryError struct {
	After time.Duration
	Err   error
}

func (e *RetryError) Error() string { return e.Err.Error() }
func (e *RetryError) Unwrap() error { return e.Err }

// Limits of the remote store.
const (
	MaxBatch       = 500
	maxBatchBytes  = 6 << 20
	maxRecordBytes = 60 << 10 // below the store's 64 KiB with room for event_id
)

type shipState struct {
	Offset int64 `json:"offset"`
	// Head is the hash of the journal's first line: another head means
	// the journal was rotated since.
	Head string `json:"head"`
}

// Run ships until ctx ends, then makes one last short attempt.
func (s *Shipper) Run(ctx context.Context) {
	every := s.Every
	if every <= 0 {
		every = 10 * time.Second
	}
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			s.Once(fctx)
			cancel()
			return
		case <-t.C:
		}
		wait := every
		if err := s.Once(ctx); err != nil {
			var re *RetryError
			if errors.As(err, &re) && re.After > wait {
				wait = re.After
			}
			if s.Logger != nil && ctx.Err() == nil {
				s.Logger.Warn("audit: shipping to the panel failed; will retry", "err", err)
			}
		}
		t.Reset(wait)
	}
}

// Once sends everything not sent yet.
func (s *Shipper) Once(ctx context.Context) error {
	st := s.load()
	head, err := firstLine(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if head == "" {
		return nil
	}
	if st.Offset > 0 && st.Head != head {
		// Rotated: finish the newest rotated file, then start over.
		if prev := s.lastRotated(); prev != "" {
			if _, err := s.ship(ctx, prev, st.Offset, func(int64) error { return nil }); err != nil {
				return err
			}
		}
		st = shipState{}
		if err := s.save(st); err != nil {
			return err
		}
	}
	_, err = s.ship(ctx, s.Path, st.Offset, func(off int64) error {
		return s.save(shipState{Offset: off, Head: head})
	})
	return err
}

// ship sends complete lines of path from off, calling saved after each
// batch with the offset reached.
func (s *Shipper) ship(ctx context.Context, path string, off int64, saved func(int64) error) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return off, err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return off, err
	}
	r := bufio.NewReaderSize(f, 256<<10)
	var batch []json.RawMessage
	size, pos := 0, off
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := s.Send(ctx, batch); err != nil {
			return err
		}
		batch, size = nil, 0
		return saved(pos)
	}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			// EOF, or a line still being written: stop before it.
			break
		}
		recs, perr := Prepare(bytes.TrimSpace(line))
		if perr != nil && s.Logger != nil {
			s.Logger.Warn("audit: a journal line is not a record; skipped", "offset", pos, "err", perr)
		}
		for _, rec := range recs {
			if len(batch) == MaxBatch || size+len(rec) > maxBatchBytes {
				if err := flush(); err != nil {
					return pos, err
				}
			}
			batch, size = append(batch, rec), size+len(rec)
		}
		pos += int64(len(line))
	}
	return pos, flush()
}

// Prepare turns a journal line into the records the store takes: an
// event_id from the line's hash, and a record too large split by results
// into parts ("event_id-partN", with part and parts set).
func Prepare(line []byte) ([]json.RawMessage, error) {
	if len(line) == 0 {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(line)
	id := hex.EncodeToString(sum[:16])
	m["event_id"], _ = json.Marshal(id)
	if b, _ := json.Marshal(m); len(b) <= maxRecordBytes {
		return []json.RawMessage{b}, nil
	}
	var results []json.RawMessage
	json.Unmarshal(m["results"], &results)
	delete(m, "results")
	delete(m, "targets") // each part names its own devices
	delete(m, "args")    // too big already: kept in the local journal only
	base, _ := json.Marshal(m)
	room := maxRecordBytes - len(base) - 256
	if room < 4<<10 {
		return nil, fmt.Errorf("record of %d bytes cannot be split", len(line))
	}
	var parts [][]json.RawMessage
	var cur []json.RawMessage
	n := 0
	for _, r := range results {
		var d struct {
			Device string `json:"device"`
		}
		json.Unmarshal(r, &d)
		cost := len(r) + 1 + len(d.Device) + 4 // the result and its entry in targets
		if n+cost > room && len(cur) > 0 {
			parts, cur, n = append(parts, cur), nil, 0
		}
		cur, n = append(cur, r), n+cost
	}
	if len(cur) > 0 || len(parts) == 0 {
		parts = append(parts, cur)
	}
	out := make([]json.RawMessage, 0, len(parts))
	for i, p := range parts {
		pm := make(map[string]json.RawMessage, len(m)+4)
		for k, v := range m {
			pm[k] = v
		}
		pm["event_id"], _ = json.Marshal(id + "-part" + strconv.Itoa(i+1))
		pm["part"], _ = json.Marshal(i + 1)
		pm["parts"], _ = json.Marshal(len(parts))
		pm["results"], _ = json.Marshal(p)
		var ids []string
		for _, r := range p {
			var d struct {
				Device string `json:"device"`
			}
			json.Unmarshal(r, &d)
			ids = append(ids, d.Device)
		}
		pm["targets"], _ = json.Marshal(ids)
		b, _ := json.Marshal(pm)
		out = append(out, b)
	}
	return out, nil
}

func (s *Shipper) statePath() string {
	if s.State != "" {
		return s.State
	}
	return s.Path + ".shipped"
}

func (s *Shipper) load() shipState {
	var st shipState
	b, err := os.ReadFile(s.statePath())
	if err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

func (s *Shipper) save(st shipState) error {
	b, _ := json.Marshal(st)
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath())
}

func (s *Shipper) lastRotated() string {
	ext := filepath.Ext(s.Path)
	base := strings.TrimSuffix(s.Path, ext)
	old, _ := filepath.Glob(base + "-*" + ext)
	sort.Strings(old)
	if len(old) == 0 {
		return ""
	}
	return old[len(old)-1]
}

// firstLine hashes the file's first complete line ("" while it has none).
func firstLine(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	line, err := bufio.NewReaderSize(f, 64<<10).ReadBytes('\n')
	if err != nil {
		return "", nil
	}
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:8]), nil
}
