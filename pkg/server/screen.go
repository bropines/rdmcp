package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdcli/pkg/rdclient"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
)

// Screener takes screenshots (connect.Connector in the binary).
type Screener interface {
	Screenshot(ctx context.Context, d inventory.Device, display int) ([]byte, error)
}

// maxScreenshot bounds the image put in a reply.
const maxScreenshot = 8 << 20

type screenshotIn struct {
	Device  string `json:"device" jsonschema:"ID, alias or hostname"`
	Display *int   `json:"display,omitempty" jsonschema:"display index, 0 is the first; default the display RustDesk shows first"`
}

type screenshotOut struct {
	Device     string `json:"device"`
	Bytes      int    `json:"bytes"`
	SHA256     string `json:"sha256"`
	ApprovedBy string `json:"approved_by,omitempty"`
}

func (s *Server) toolScreenshot(ctx context.Context, req *mcp.CallToolRequest, in screenshotIn) (*mcp.CallToolResult, screenshotOut, error) {
	sc, ok := s.Exec.(Screener)
	if s.Screen != nil {
		sc, ok = s.Screen, true
	}
	if !ok || sc == nil {
		return nil, screenshotOut{}, errors.New("devices cannot be reached: no RustDesk server profile is configured (see `rdmcp check`)")
	}
	v, err := s.view(ctx)
	if err != nil {
		return nil, screenshotOut{}, err
	}
	d, err := findDevice(v, in.Device)
	if err != nil {
		return nil, screenshotOut{}, err
	}
	var denied []policy.Denial
	devs := []inventory.Device{d}
	if d.OSFamily == inventory.OSIOS {
		denied, devs = []policy.Denial{{Device: d.ID, Reason: "RustDesk on iOS cannot be controlled or viewed"}}, nil
	}
	display := -1
	if in.Display != nil {
		display = *in.Display
	}
	what := "screenshot of the first display"
	if display >= 0 {
		what = fmt.Sprintf("screenshot of display %d", display)
	}
	g, ask, err := s.authorize(ctx, req, gate{level: policy.Screen, devices: devs, summary: what, denied: denied})
	if err != nil {
		return nil, screenshotOut{}, err
	}
	if ask != nil {
		return ask, screenshotOut{}, nil
	}

	start := s.now()
	png, err := sc.Screenshot(ctx, d, display)
	rec := audit.Record{Targets: []string{d.ID}, Level: string(policy.Screen), ApprovedBy: g.approvedBy,
		Reason: g.reason(), DurationMS: s.now().Sub(start).Milliseconds()}
	dr := audit.DeviceResult{Device: d.ID, Status: string(rdclient.StatusOK), DurationMS: rec.DurationMS}
	if err != nil {
		dr.Status, rec.Error = string(rdclient.Classify(err)), err.Error()
	} else {
		dr.OutputDigest(png)
	}
	rec.Results = []audit.DeviceResult{dr}
	if jerr := s.journal(ctx, req, rec); jerr != nil {
		return nil, screenshotOut{}, jerr
	}
	if err != nil {
		return nil, screenshotOut{}, fmt.Errorf("%s: %s: %v", d.Name(), dr.Status, err)
	}
	sum := sha256.Sum256(png)
	out := screenshotOut{Device: d.ID, Bytes: len(png), SHA256: hex.EncodeToString(sum[:]), ApprovedBy: g.approvedBy}
	img, mime, err := fitScreenshot(png)
	if err != nil {
		return nil, out, fmt.Errorf("%s: the screenshot is not a readable PNG: %v", d.Name(), err)
	}
	if len(img) > maxScreenshot {
		return nil, out, fmt.Errorf("%s: the screenshot is %d bytes, more than %d a reply may carry", d.Name(), len(img), maxScreenshot)
	}
	note := ""
	if mime != "image/png" {
		note = fmt.Sprintf(" (scaled down from a %d KiB PNG)", len(png)>>10)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.TextContent{Text: fmt.Sprintf("%s (%s): %s, %d KiB %s%s", d.Name(), d.ID, what, len(img)>>10, mime, note)},
		&mcp.ImageContent{Data: img, MIMEType: mime},
	}}, out, nil
}
