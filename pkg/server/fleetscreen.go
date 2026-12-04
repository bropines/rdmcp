package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/report"
)

// FleetScreener takes screenshots on many devices into a folder
// (connect.Connector in the binary).
type FleetScreener interface {
	Screenshots(ctx context.Context, devs []inventory.Device, display int, dir string, o connect.ExecOptions,
		onResult func(i int, it report.Item)) []report.Item
}

// Thumbnails put in a fleet_screenshot reply: at most this many, this big.
const (
	maxThumbs = 4
	thumbEdge = 1024
)

type fleetScreenIn struct {
	Snapshot string `json:"snapshot_id,omitempty" jsonschema:"snapshot from targets_resolve; required for more than one device"`
	Device   string `json:"device,omitempty" jsonschema:"one device (ID, alias or hostname) instead of a snapshot"`
	Display  *int   `json:"display,omitempty" jsonschema:"display index, 0 is the first; default the display RustDesk shows first"`
	Timeout  int    `json:"timeout_seconds,omitempty" jsonschema:"per device, login included"`
	Parallel int    `json:"parallel,omitempty" jsonschema:"devices at a time"`
	Wait     *int   `json:"wait_seconds,omitempty" jsonschema:"wait this long for results before returning the job id (default 30, max 60)"`
}

func (s *Server) toolFleetScreenshot(ctx context.Context, req *mcp.CallToolRequest, in fleetScreenIn) (*mcp.CallToolResult, execOut, error) {
	fs, ok := s.Exec.(FleetScreener)
	if s.FleetScreen != nil {
		fs, ok = s.FleetScreen, true
	}
	if !ok || fs == nil {
		return nil, execOut{}, errors.New("devices cannot be reached: no RustDesk server profile is configured (see `rdmcp check`)")
	}
	if s.Files.Inbox == "" {
		return nil, execOut{}, errors.New("fleet_screenshot needs an inbox folder in the config (files.inbox)")
	}
	t, err := s.actionTargets(ctx, in.Snapshot, in.Device)
	if err != nil {
		return nil, execOut{}, err
	}
	display := -1
	if in.Display != nil {
		display = *in.Display
	}
	dir := filepath.Join(s.Files.Inbox, s.now().Format("20060102-150405")+"-screens")
	res, out, err := s.runAction(ctx, req, action{
		tool: "fleet_screenshot", level: policy.Screen, summary: "screenshots", targets: t,
		command: viewable, wait: in.Wait, noPolite: true,
		opts: connect.ExecOptions{Timeout: s.Limits.timeout(in.Timeout), Parallel: in.Parallel},
		run: func(ctx context.Context, devs []inventory.Device, eo connect.ExecOptions, onResult func(int, report.Item)) []report.Item {
			return fs.Screenshots(ctx, devs, display, dir, eo, onResult)
		},
	})
	if err != nil || res == nil || res.IsError {
		return res, out, err
	}
	res.Content = append(res.Content, thumbnails(dir)...)
	return res, out, nil
}

// viewable accepts every device whose screen RustDesk can show.
func viewable(d *inventory.Device) (string, string) {
	if d.OSFamily == inventory.OSIOS {
		return "", "RustDesk on iOS cannot be controlled or viewed"
	}
	return "screenshot", ""
}

// thumbnails returns up to maxThumbs of the screenshots in dir, scaled to
// thumbEdge; with more, none (the files are listed in the report).
func thumbnails(dir string) []mcp.Content {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".png") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 || len(names) > maxThumbs {
		return nil
	}
	slices.Sort(names)
	var out []mcp.Content
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			continue
		}
		var b bytes.Buffer
		if jpeg.Encode(&b, shrink(img, thumbEdge), &jpeg.Options{Quality: 80}) != nil {
			continue
		}
		out = append(out, &mcp.TextContent{Text: fmt.Sprintf("%s:", strings.TrimSuffix(n, ".png"))},
			&mcp.ImageContent{Data: b.Bytes(), MIMEType: "image/jpeg"})
	}
	return out
}
