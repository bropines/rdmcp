// Package connect reaches inventory devices through rdcli: it builds rdcli
// targets for them and keeps one session pool for the process.
//
// Where the server comes from: the rendezvous server, relay and key are a
// server profile of rdcli's config (rdcli server import / add). With RD Panel
// the agent's account signs in with a short-lived client token minted from
// its API token, so hbbs applies the panel's connection rules to the agent,
// and the device passwords come from the address books that account sees.
package connect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/rdclient"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// TokenSource gives the client token for MUST_LOGIN and the client API
// (rdpanel.Provider implements it).
type TokenSource interface {
	ClientTokenString(ctx context.Context) (token string, err error)
	Origin() string
}

// Connector turns inventory devices into rdcli targets.
type Connector struct {
	Store  *config.Store
	Server string      // profile name; "" the default one
	Panel  TokenSource // nil: the profile's own login token is used
	Client *rdclient.Client
	Pool   *rdclient.Pool
	// Limiter bounds the devices worked on at once across all jobs.
	Limiter fleet.Limiter
}

// Options configures New.
type Options struct {
	ConnectTimeout time.Duration // a whole login (default 20 s)
	Idle           time.Duration // idle sessions are closed after this (default 5 min)
	Logger         *slog.Logger
	MyName         string // shown on the device (default "RdMCP")
	MaxConnections int    // devices worked on at once in the process (default 32)
}

// New returns a connector over rdcli's config store.
func New(store *config.Store, server string, panel TokenSource, o Options) *Connector {
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 20 * time.Second
	}
	if o.MyName == "" {
		o.MyName = "RdMCP (" + rdclient.Hostname() + ")"
	}
	c := &rdclient.Client{
		Config:         store,
		Logger:         o.Logger,
		MyName:         o.MyName,
		ConnectTimeout: o.ConnectTimeout,
		// An agent does not sit waiting for a person to click Accept:
		// a device without a stored password reports approval_required.
		NoApprovalWait: true,
	}
	if o.MaxConnections <= 0 {
		o.MaxConnections = 32
	}
	return &Connector{Store: store, Server: server, Panel: panel, Client: c,
		Pool: &rdclient.Pool{Client: c, Idle: o.Idle}, Limiter: fleet.NewLimiter(o.MaxConnections)}
}

// ErrNoProfile: rdcli's config has no server profile to reach devices with.
var ErrNoProfile = errors.New("no RustDesk server profile in rdcli's config: run `rdcli server import` (from an installed RustDesk) or `rdcli server add`, or set rdcli.server in rdmcp.yaml")

// Profile is the server profile devices are reached with, with the panel's
// client token in place of the profile's own login.
func (c *Connector) Profile(ctx context.Context) (config.Server, error) {
	_, p, err := c.Store.Get().Server(c.Server)
	if err != nil {
		return config.Server{}, err
	}
	if p == nil {
		return config.Server{}, ErrNoProfile
	}
	prof := *p
	if c.Panel != nil {
		tok, err := c.Panel.ClientTokenString(ctx)
		if err != nil {
			return config.Server{}, fmt.Errorf("panel client token: %w", err)
		}
		prof.Token, prof.API = tok, c.Panel.Origin()
		if prof.User == "" {
			prof.User = "rdmcp"
		}
	}
	return prof, nil
}

// Targets builds one target per device, in order.
func (c *Connector) Targets(ctx context.Context, devs []inventory.Device) ([]*rdclient.Target, error) {
	prof, err := c.Profile(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*rdclient.Target, len(devs))
	for i, d := range devs {
		t, err := rdclient.NewTarget(d.ID, prof)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", d.Name(), err)
		}
		t.Alias = d.Name()
		t.Server = c.Server
		out[i] = t
	}
	return out, nil
}

// Online maps device IDs to the inventory's presence where known (nil when
// nothing is known, so the runner asks hbbs itself).
func Online(devs []inventory.Device) map[string]bool {
	var m map[string]bool
	for _, d := range devs {
		if d.Presence.Known {
			if m == nil {
				m = map[string]bool{}
			}
			m[d.ID] = d.Presence.Online
		}
	}
	if m != nil && len(m) < len(devs) {
		// Partial knowledge: let the runner ask hbbs about everyone.
		return nil
	}
	return m
}

// Close closes every pooled session.
func (c *Connector) Close() error { return c.Pool.Close() }

// Screenshot has the device take a PNG of a display (display < 0: the
// first one shown), through a view-only remote session.
func (c *Connector) Screenshot(ctx context.Context, d inventory.Device, display int) ([]byte, error) {
	ts, err := c.Targets(ctx, []inventory.Device{d})
	if err != nil {
		return nil, err
	}
	if c.Limiter != nil {
		if err := c.Limiter.Acquire(ctx); err != nil {
			return nil, err
		}
		defer c.Limiter.Release()
	}
	return c.Client.Screenshot(ctx, ts[0], display)
}
