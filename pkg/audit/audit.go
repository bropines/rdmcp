// Package audit is RdMCP's append-only action journal: one JSON line per
// tool call, with who asked, what, on which devices, what the policy decided,
// who approved and what came out on each device.
//
// Secrets are redacted before a record is written: argument keys that name a
// credential and values that look like API tokens. Device output is never
// stored, only its SHA-256, so the journal stays small and cannot leak what a
// command printed.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Decision is what the policy said about a call.
type Decision string

const (
	Allow    Decision = "allow"
	Deny     Decision = "deny"
	Approval Decision = "approval_required"
)

// Record is one journal line.
type Record struct {
	Time     time.Time      `json:"time"`
	Actor    string         `json:"actor,omitempty"` // MCP client / token owner
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args,omitempty"`
	Targets  []string       `json:"targets,omitempty"` // device IDs
	Snapshot string         `json:"snapshot,omitempty"`
	Level    string         `json:"level,omitempty"` // read, exec, write, forward, dangerous
	Decision Decision       `json:"decision"`
	Reason   string         `json:"reason,omitempty"`
	// ApprovedBy names the human and channel that approved the call.
	ApprovedBy string         `json:"approved_by,omitempty"`
	Job        string         `json:"job,omitempty"`
	Results    []DeviceResult `json:"results,omitempty"`
	Error      string         `json:"error,omitempty"`
	DurationMS int64          `json:"duration_ms,omitempty"`
}

// DeviceResult is the outcome on one device.
type DeviceResult struct {
	Device     string `json:"device"`
	Status     string `json:"status"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	OutputSHA  string `json:"output_sha256,omitempty"`
	OutputLen  int    `json:"output_len,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// OutputDigest fills OutputSHA and OutputLen from the device output.
func (r *DeviceResult) OutputDigest(out []byte) {
	if len(out) == 0 {
		return
	}
	sum := sha256.Sum256(out)
	r.OutputSHA, r.OutputLen = hex.EncodeToString(sum[:]), len(out)
}

// Options configures a Log.
type Options struct {
	// MaxBytes rotates the file when it grows past this size (default 64 MiB).
	MaxBytes int64
	// Keep is how many rotated files to keep (default 10).
	Keep int
}

// Log is an append-only JSONL journal. It is safe for concurrent use.
type Log struct {
	path string
	opt  Options
	now  func() time.Time

	mu   sync.Mutex
	f    *os.File
	size int64
}

// Open opens (creating) the journal at path with mode 0600.
func Open(path string, opt Options) (*Log, error) {
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = 64 << 20
	}
	if opt.Keep <= 0 {
		opt.Keep = 10
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	l := &Log{path: path, opt: opt, now: time.Now}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("audit: %w", err)
	}
	l.f, l.size = f, st.Size()
	return nil
}

// ErrClosed: the journal was closed. Callers must refuse the action rather
// than run it unjournaled.
var ErrClosed = errors.New("audit: journal closed")

// Write appends r, redacted. It returns only after the line reached the OS
// and was synced: a failed write means the action must not proceed.
func (l *Log) Write(r Record) error {
	if r.Time.IsZero() {
		r.Time = l.now()
	}
	r.Time = r.Time.UTC()
	r.Args = Redact(r.Args)
	r.Reason, r.Error = RedactString(r.Reason), RedactString(r.Error)
	line, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return ErrClosed
	}
	if l.size > 0 && l.size+int64(len(line)) > l.opt.MaxBytes {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	n, err := l.f.Write(line)
	l.size += int64(n)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

func (l *Log) rotate() error {
	if err := l.f.Close(); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	l.f = nil
	ext := filepath.Ext(l.path)
	base := strings.TrimSuffix(l.path, ext)
	rotated := fmt.Sprintf("%s-%s%s", base, l.now().UTC().Format("20060102T150405.000000000"), ext)
	if err := os.Rename(l.path, rotated); err != nil {
		return fmt.Errorf("audit: rotate: %w", err)
	}
	old, _ := filepath.Glob(base + "-*" + ext)
	sort.Strings(old)
	for len(old) > l.opt.Keep {
		os.Remove(old[0])
		old = old[1:]
	}
	return l.open()
}

// Close closes the journal; later writes fail with ErrClosed.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

const redacted = "[redacted]"

// secretKey matches argument names that carry credentials.
var secretKey = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|hash|api[_-]?key|private[_-]?key|credential|(^|[_\-])t?otp($|[_\-]))`)

// secretValue matches values that look like tokens: RD Panel API tokens,
// bearer headers, JWTs.
var secretValue = regexp.MustCompile(`rdp_[A-Za-z0-9_\-]{8,}|(?i:bearer)\s+[A-Za-z0-9._\-]{8,}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`)

// Redact returns a copy of args with secret-named keys replaced and token-like
// values masked, recursively. Booleans under secret names stay (has_password).
func Redact(args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		if _, isBool := v.(bool); secretKey.MatchString(k) && !isBool && v != nil {
			out[k] = redacted
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch x := v.(type) {
	case string:
		return RedactString(x)
	case map[string]any:
		return Redact(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = redactValue(e)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = RedactString(e)
		}
		return out
	}
	return v
}

// RedactString masks token-like substrings of s.
func RedactString(s string) string {
	return secretValue.ReplaceAllString(s, redacted)
}
