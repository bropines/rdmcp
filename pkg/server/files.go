package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/rdclient"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/report"
)

// Filer moves files to and from devices (connect.Connector in the binary).
type Filer interface {
	ListDir(ctx context.Context, d inventory.Device, path string, hidden bool) (string, []files.Entry, error)
	ReadFile(ctx context.Context, d inventory.Device, path string, max int64) ([]byte, error)
	Push(ctx context.Context, devs []inventory.Device, local, remote string, o connect.TransferOptions,
		onResult func(i int, it report.Item)) []report.Item
	Pull(ctx context.Context, devs []inventory.Device, remote, dir string, o connect.TransferOptions,
		onResult func(i int, it report.Item)) []report.Item
}

// Files says where pushed files may come from and pulled files go.
type Files struct {
	Outbox string // fleet_push local_path must be inside it
	Inbox  string // fleet_pull writes here, one folder per job
}

const (
	readDefault = 256 << 10
	readMax     = 4 << 20
	listMax     = 500
)

func (s *Server) filer() (Filer, error) {
	f, ok := s.Exec.(Filer)
	if s.Filer != nil {
		f, ok = s.Filer, true
	}
	if !ok || f == nil {
		return nil, errors.New("devices cannot be reached: no RustDesk server profile is configured (see `rdmcp check`)")
	}
	return f, nil
}

// oneDevice finds a device for a single-device file call and authorizes it.
func (s *Server) oneDevice(ctx context.Context, req *mcp.CallToolRequest, device, summary string) (inventory.Device, *granted, *mcp.CallToolResult, error) {
	v, err := s.view(ctx)
	if err != nil {
		return inventory.Device{}, nil, nil, err
	}
	d, err := findDevice(v, device)
	if err != nil {
		return inventory.Device{}, nil, nil, err
	}
	var denied []policy.Denial
	devs := []inventory.Device{d}
	if d.OSFamily == inventory.OSIOS {
		denied, devs = []policy.Denial{{Device: d.ID, Reason: "RustDesk on iOS has no file transfer"}}, nil
	}
	g, ask, err := s.authorize(ctx, req, gate{level: policy.Write, devices: devs, summary: summary, denied: denied})
	return d, g, ask, err
}

func (s *Server) journalOne(ctx context.Context, req *mcp.CallToolRequest, d inventory.Device, g *granted,
	start int64, data []byte, err error) error {
	rec := audit.Record{Targets: []string{d.ID}, Level: string(policy.Write), ApprovedBy: g.approvedBy,
		Reason: g.reason(), DurationMS: s.now().UnixMilli() - start}
	dr := audit.DeviceResult{Device: d.ID, Status: string(rdclient.StatusOK), DurationMS: rec.DurationMS}
	if err != nil {
		dr.Status, rec.Error = string(rdclient.Classify(err)), err.Error()
	} else if data != nil {
		dr.OutputDigest(data)
	}
	rec.Results = []audit.DeviceResult{dr}
	return s.journal(ctx, req, rec)
}

type listDirIn struct {
	Device string `json:"device" jsonschema:"ID, alias or hostname"`
	Path   string `json:"path,omitempty" jsonschema:"folder; empty or ~ is the home folder, / on Windows lists the drives"`
	Hidden bool   `json:"hidden,omitempty" jsonschema:"include hidden files"`
}

type listDirOut struct {
	Path    string        `json:"path"`
	Entries []files.Entry `json:"entries"`
	More    int           `json:"more,omitempty"`
}

func (s *Server) toolListDir(ctx context.Context, req *mcp.CallToolRequest, in listDirIn) (*mcp.CallToolResult, listDirOut, error) {
	f, err := s.filer()
	if err != nil {
		return nil, listDirOut{}, err
	}
	d, g, ask, err := s.oneDevice(ctx, req, in.Device, "list folder "+orDash(in.Path))
	if err != nil || ask != nil {
		return ask, listDirOut{}, err
	}
	start := s.now().UnixMilli()
	dir, es, err := f.ListDir(ctx, d, in.Path, in.Hidden)
	if jerr := s.journalOne(ctx, req, d, g, start, nil, err); jerr != nil {
		return nil, listDirOut{}, jerr
	}
	if err != nil {
		return nil, listDirOut{}, fmt.Errorf("%s: %v", d.Name(), err)
	}
	out := listDirOut{Path: dir, Entries: es}
	if len(es) > listMax {
		out.Entries, out.More = es[:listMax], len(es)-listMax
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s (%d entries)\n", d.Name(), dir, len(es))
	for _, e := range out.Entries {
		kind := "file"
		switch {
		case e.IsDrive:
			kind = "drive"
		case e.IsDir:
			kind = "dir"
		case e.IsSymlink:
			kind = "link"
		}
		mod := ""
		if !e.ModTime.IsZero() {
			mod = e.ModTime.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(&b, "%-5s %12s  %s  %s\n", kind, sizeOrDash(e), mod, e.Name)
	}
	if out.More > 0 {
		fmt.Fprintf(&b, "… %d more not shown\n", out.More)
	}
	return text(b.String()), out, nil
}

func sizeOrDash(e files.Entry) string {
	if e.IsDir || e.IsDrive {
		return "-"
	}
	return fmt.Sprint(e.Size)
}

type readFileIn struct {
	Device   string `json:"device" jsonschema:"ID, alias or hostname"`
	Path     string `json:"path" jsonschema:"full path of the file on the device"`
	MaxBytes int64  `json:"max_bytes,omitempty" jsonschema:"refuse files larger than this (default 256 KiB, max 4 MiB); use fleet_pull for bigger ones"`
}

type readFileOut struct {
	Path   string `json:"path"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
	Text   bool   `json:"text"`
}

func (s *Server) toolReadFile(ctx context.Context, req *mcp.CallToolRequest, in readFileIn) (*mcp.CallToolResult, readFileOut, error) {
	if in.Path == "" {
		return nil, readFileOut{}, errors.New("path is required")
	}
	f, err := s.filer()
	if err != nil {
		return nil, readFileOut{}, err
	}
	max := in.MaxBytes
	if max <= 0 {
		max = readDefault
	}
	max = min(max, readMax)
	d, g, ask, err := s.oneDevice(ctx, req, in.Device, "read file "+in.Path)
	if err != nil || ask != nil {
		return ask, readFileOut{}, err
	}
	start := s.now().UnixMilli()
	data, err := f.ReadFile(ctx, d, in.Path, max)
	if jerr := s.journalOne(ctx, req, d, g, start, data, err); jerr != nil {
		return nil, readFileOut{}, jerr
	}
	if err != nil {
		return nil, readFileOut{}, fmt.Errorf("%s: %v", d.Name(), err)
	}
	sum := sha256.Sum256(data)
	out := readFileOut{Path: in.Path, Bytes: len(data), SHA256: hex.EncodeToString(sum[:])}
	txt, ok := decodeText(data)
	out.Text = ok
	if !ok {
		return text(fmt.Sprintf("%s: %s is binary, %d bytes, sha256 %s; use fleet_pull to fetch it", d.Name(), in.Path, len(data), out.SHA256)), out, nil
	}
	return text(fmt.Sprintf("%s: %s, %d bytes\n```\n%s\n```", d.Name(), in.Path, len(data), strings.TrimRight(txt, "\r\n"))), out, nil
}

// decodeText returns data as text when it is UTF-8 or UTF-16 with a BOM.
func decodeText(b []byte) (string, bool) {
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE, len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		le := b[0] == 0xFF
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			if le {
				u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
			} else {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			}
		}
		return string(utf16.Decode(u)), true
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		b = b[3:]
	}
	if !utf8.Valid(b) || strings.ContainsRune(string(b), 0) {
		return "", false
	}
	return string(b), true
}

type pushIn struct {
	Snapshot     string `json:"snapshot_id,omitempty" jsonschema:"snapshot from targets_resolve; required for more than one device"`
	Device       string `json:"device,omitempty" jsonschema:"one device (ID, alias or hostname) instead of a snapshot"`
	LocalPath    string `json:"local_path,omitempty" jsonschema:"file or folder on the rdmcp machine, inside the configured outbox folder (relative paths are taken from it)"`
	Content      string `json:"content,omitempty" jsonschema:"text to upload as a file, in place of local_path"`
	RemotePath   string `json:"remote_path" jsonschema:"where the copy goes; ending in / or \\ puts it into that folder under its own name"`
	Recursive    bool   `json:"recursive,omitempty" jsonschema:"allow a folder"`
	SkipExisting bool   `json:"skip_existing,omitempty" jsonschema:"leave files that already exist on the device"`
	Timeout      int    `json:"timeout_seconds,omitempty" jsonschema:"per device, login included"`
	Parallel     int    `json:"parallel,omitempty" jsonschema:"devices at a time"`
	Wait         *int   `json:"wait_seconds,omitempty" jsonschema:"wait this long for results before returning the job id (default 30, max 60)"`
}

func (s *Server) toolPush(ctx context.Context, req *mcp.CallToolRequest, in pushIn) (*mcp.CallToolResult, execOut, error) {
	f, err := s.filer()
	if err != nil {
		return nil, execOut{}, err
	}
	if in.RemotePath == "" {
		return nil, execOut{}, errors.New("remote_path is required")
	}
	if (in.LocalPath == "") == (in.Content == "") {
		return nil, execOut{}, errors.New("give exactly one of local_path and content")
	}
	local, cleanup, err := s.pushSource(in)
	if err != nil {
		return nil, execOut{}, err
	}
	t, err := s.actionTargets(ctx, in.Snapshot, in.Device)
	if err != nil {
		cleanup()
		return nil, execOut{}, err
	}
	what := in.LocalPath
	if in.Content != "" {
		what = fmt.Sprintf("%d bytes of text", len(in.Content))
	}
	o := connect.TransferOptions{ExecOptions: connect.ExecOptions{Timeout: s.Limits.timeout(in.Timeout), Parallel: in.Parallel},
		Recursive: in.Recursive, SkipExisting: in.SkipExisting}
	return s.runAction(ctx, req, action{
		tool: "fleet_push", level: policy.Write, summary: "push " + what + " to " + in.RemotePath, targets: t,
		command: fileCapable, wait: in.Wait, noPolite: true, changes: true, done: cleanup,
		run: func(ctx context.Context, devs []inventory.Device, eo connect.ExecOptions, onResult func(int, report.Item)) []report.Item {
			o.Parallel = eo.Parallel
			return f.Push(ctx, devs, local, in.RemotePath, o, onResult)
		},
	})
}

// pushSource is the local file to upload: content written to a temporary
// file, or local_path checked to lie inside the outbox.
func (s *Server) pushSource(in pushIn) (string, func(), error) {
	if in.Content != "" {
		dir, err := os.MkdirTemp("", "rdmcp-push-*")
		if err != nil {
			return "", nil, err
		}
		name := "file.txt"
		if b := filepath.Base(strings.ReplaceAll(in.RemotePath, `\`, "/")); b != "" && b != "." && b != "/" &&
			!strings.HasSuffix(in.RemotePath, "/") && !strings.HasSuffix(in.RemotePath, `\`) {
			name = b
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(in.Content), 0o600); err != nil {
			os.RemoveAll(dir)
			return "", nil, err
		}
		return p, func() { os.RemoveAll(dir) }, nil
	}
	if s.Files.Outbox == "" {
		return "", nil, errors.New("local_path needs an outbox folder in the config (files.outbox); content works without one")
	}
	box, err := filepath.EvalSymlinks(s.Files.Outbox)
	if err != nil {
		return "", nil, fmt.Errorf("outbox: %w", err)
	}
	p := in.LocalPath
	if !filepath.IsAbs(p) {
		p = filepath.Join(box, p)
	}
	outside := fmt.Errorf("local_path must be inside the outbox %s", box)
	if !inside(box, filepath.Clean(p)) {
		return "", nil, outside
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", nil, fmt.Errorf("local_path: %w", err)
	}
	if !inside(box, real) { // a link out of the outbox
		return "", nil, outside
	}
	return real, func() {}, nil
}

type pullIn struct {
	Snapshot   string `json:"snapshot_id,omitempty" jsonschema:"snapshot from targets_resolve; required for more than one device"`
	Device     string `json:"device,omitempty" jsonschema:"one device (ID, alias or hostname) instead of a snapshot"`
	RemotePath string `json:"remote_path" jsonschema:"file, or with recursive a folder, on the devices"`
	Recursive  bool   `json:"recursive,omitempty" jsonschema:"allow a folder"`
	Timeout    int    `json:"timeout_seconds,omitempty" jsonschema:"per device, login included"`
	Parallel   int    `json:"parallel,omitempty" jsonschema:"devices at a time"`
	Wait       *int   `json:"wait_seconds,omitempty" jsonschema:"wait this long for results before returning the job id (default 30, max 60)"`
}

func (s *Server) toolPull(ctx context.Context, req *mcp.CallToolRequest, in pullIn) (*mcp.CallToolResult, execOut, error) {
	f, err := s.filer()
	if err != nil {
		return nil, execOut{}, err
	}
	if in.RemotePath == "" {
		return nil, execOut{}, errors.New("remote_path is required")
	}
	if s.Files.Inbox == "" {
		return nil, execOut{}, errors.New("fleet_pull needs an inbox folder in the config (files.inbox)")
	}
	t, err := s.actionTargets(ctx, in.Snapshot, in.Device)
	if err != nil {
		return nil, execOut{}, err
	}
	dir := filepath.Join(s.Files.Inbox, s.now().Format("20060102-150405"))
	o := connect.TransferOptions{ExecOptions: connect.ExecOptions{Timeout: s.Limits.timeout(in.Timeout), Parallel: in.Parallel},
		Recursive: in.Recursive}
	return s.runAction(ctx, req, action{
		tool: "fleet_pull", level: policy.Write, summary: "pull " + in.RemotePath, targets: t,
		command: fileCapable, wait: in.Wait, noPolite: true,
		run: func(ctx context.Context, devs []inventory.Device, eo connect.ExecOptions, onResult func(int, report.Item)) []report.Item {
			o.Parallel = eo.Parallel
			return f.Pull(ctx, devs, in.RemotePath, dir, o, onResult)
		},
	})
}

// fileCapable accepts every device that has file transfer.
func fileCapable(d *inventory.Device) (string, string) {
	if d.OSFamily == inventory.OSIOS {
		return "", "RustDesk on iOS has no file transfer"
	}
	return "file", ""
}

func inside(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
