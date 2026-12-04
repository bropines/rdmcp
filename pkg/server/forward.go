package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
)

// Forwarder opens port forwardings (connect.Connector in the binary).
type Forwarder interface {
	Forward(ctx context.Context, d inventory.Device, host string, port int32, bind string) (net.Addr, bool, error)
}

type forwarding struct {
	ID      string    `json:"id"`
	Device  string    `json:"device"`
	Name    string    `json:"name"`
	Target  string    `json:"target"`
	Local   string    `json:"local"`
	Expires time.Time `json:"expires"`
	Legacy  bool      `json:"unencrypted,omitempty"`
	cancel  context.CancelFunc
}

type forwards struct {
	mu sync.Mutex
	m  map[string]*forwarding
}

const (
	forwardTTL    = 30 * time.Minute
	forwardMaxTTL = 8 * time.Hour
	forwardMax    = 16
)

type forwardOpenIn struct {
	Device     string `json:"device" jsonschema:"ID, alias or hostname"`
	RemotePort int    `json:"remote_port" jsonschema:"port to reach, as seen from the device"`
	RemoteHost string `json:"remote_host,omitempty" jsonschema:"host to reach from the device (default 127.0.0.1: the device itself; a LAN address reaches a printer or router behind it)"`
	TTLMinutes int    `json:"ttl_minutes,omitempty" jsonschema:"close after this long (default 30, max 480)"`
}

func (s *Server) toolForwardOpen(ctx context.Context, req *mcp.CallToolRequest, in forwardOpenIn) (*mcp.CallToolResult, forwarding, error) {
	fw, ok := s.Exec.(Forwarder)
	if s.Forwarder != nil {
		fw, ok = s.Forwarder, true
	}
	if !ok || fw == nil {
		return nil, forwarding{}, errors.New("devices cannot be reached: no RustDesk server profile is configured (see `rdmcp check`)")
	}
	if in.RemotePort <= 0 || in.RemotePort > 65535 {
		return nil, forwarding{}, errors.New("remote_port must be 1..65535")
	}
	host := in.RemoteHost
	if host == "" {
		host = "127.0.0.1"
	}
	if strings.ContainsAny(host, " /\\") {
		return nil, forwarding{}, fmt.Errorf("remote_host %q is not a host name or address", host)
	}
	ttl := forwardTTL
	if in.TTLMinutes > 0 {
		ttl = min(time.Duration(in.TTLMinutes)*time.Minute, forwardMaxTTL)
	}
	s.fwd.mu.Lock()
	n := len(s.fwd.m)
	s.fwd.mu.Unlock()
	if n >= forwardMax {
		return nil, forwarding{}, fmt.Errorf("%d forwardings are open; close one first", n)
	}
	v, err := s.view(ctx)
	if err != nil {
		return nil, forwarding{}, err
	}
	d, err := findDevice(v, in.Device)
	if err != nil {
		return nil, forwarding{}, err
	}
	var denied []policy.Denial
	devs := []inventory.Device{d}
	if d.OSFamily == inventory.OSIOS || d.OSFamily == inventory.OSAndroid {
		denied, devs = []policy.Denial{{Device: d.ID, Reason: "RustDesk on " + d.OSFamily + " has no port forwarding"}}, nil
	}
	target := net.JoinHostPort(host, fmt.Sprint(in.RemotePort))
	g, ask, err := s.authorize(ctx, req, gate{level: policy.Forward, devices: devs, summary: "forward to " + target, denied: denied})
	if err != nil || ask != nil {
		return ask, forwarding{}, err
	}
	// The forwarding outlives this call: its own context, ended by the TTL
	// or device_forward_close.
	fctx, cancel := context.WithTimeout(context.Background(), ttl)
	addr, legacy, err := fw.Forward(fctx, d, host, int32(in.RemotePort), "127.0.0.1:0")
	rec := audit.Record{Targets: []string{d.ID}, Level: string(policy.Forward), ApprovedBy: g.approvedBy, Reason: g.reason()}
	if err != nil {
		cancel()
		rec.Error = err.Error()
		if jerr := s.journal(ctx, req, rec); jerr != nil {
			return nil, forwarding{}, jerr
		}
		return nil, forwarding{}, fmt.Errorf("%s: %v", d.Name(), err)
	}
	f := &forwarding{ID: "f-" + strings.ToLower(rand.Text()[:8]), Device: d.ID, Name: d.Name(), Target: target,
		Local: addr.String(), Expires: s.now().Add(ttl), Legacy: legacy, cancel: cancel}
	rec.Job = f.ID
	if jerr := s.journal(ctx, req, rec); jerr != nil {
		cancel()
		return nil, forwarding{}, jerr
	}
	s.fwd.mu.Lock()
	if s.fwd.m == nil {
		s.fwd.m = map[string]*forwarding{}
	}
	s.fwd.m[f.ID] = f
	s.fwd.mu.Unlock()
	go func() {
		<-fctx.Done()
		s.fwd.mu.Lock()
		delete(s.fwd.m, f.ID)
		s.fwd.mu.Unlock()
	}()
	msg := fmt.Sprintf("%s: %s on the device is reachable at %s on the rdmcp machine (id %s, closes at %s)",
		d.Name(), target, f.Local, f.ID, f.Expires.Format("15:04"))
	if legacy {
		msg += "\nwarning: the device has no multiplexed forwarding (RustDesk before 1.5): traffic after the login is not encrypted"
	}
	return text(msg), *f, nil
}

type forwardListIn struct{}

type forwardListOut struct {
	Forwardings []forwarding `json:"forwardings"`
}

func (s *Server) toolForwardList(ctx context.Context, req *mcp.CallToolRequest, _ forwardListIn) (*mcp.CallToolResult, forwardListOut, error) {
	s.fwd.mu.Lock()
	var out forwardListOut
	for _, f := range s.fwd.m {
		out.Forwardings = append(out.Forwardings, *f)
	}
	s.fwd.mu.Unlock()
	slices.SortFunc(out.Forwardings, func(a, b forwarding) int { return a.Expires.Compare(b.Expires) })
	var b strings.Builder
	for _, f := range out.Forwardings {
		fmt.Fprintf(&b, "%s  %s -> %s on %s, until %s\n", f.ID, f.Local, f.Target, f.Name, f.Expires.Format("15:04"))
	}
	if len(out.Forwardings) == 0 {
		b.WriteString("no open forwardings")
	}
	return text(b.String()), out, nil
}

type forwardCloseIn struct {
	ID string `json:"id" jsonschema:"forwarding id from device_forward_open or device_forward_list"`
}

func (s *Server) toolForwardClose(ctx context.Context, req *mcp.CallToolRequest, in forwardCloseIn) (*mcp.CallToolResult, struct{}, error) {
	s.fwd.mu.Lock()
	f := s.fwd.m[in.ID]
	delete(s.fwd.m, in.ID)
	s.fwd.mu.Unlock()
	if f == nil {
		return nil, struct{}{}, fmt.Errorf("no open forwarding %q", in.ID)
	}
	f.cancel()
	return text("closed " + in.ID), struct{}{}, nil
}

// CloseForwardings ends every open forwarding (at shutdown).
func (s *Server) CloseForwardings() {
	s.fwd.mu.Lock()
	defer s.fwd.mu.Unlock()
	for id, f := range s.fwd.m {
		f.cancel()
		delete(s.fwd.m, id)
	}
}
