package connect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bropines/rdcli/pkg/files"
	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/rdclient"

	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/report"
)

// withFiles runs fn on one device's file session, under the limiter.
func (c *Connector) withFiles(ctx context.Context, d inventory.Device, fn func(fc *files.Client) error) error {
	ts, err := c.Targets(ctx, []inventory.Device{d})
	if err != nil {
		return err
	}
	if c.Limiter != nil {
		if err := c.Limiter.Acquire(ctx); err != nil {
			return err
		}
		defer c.Limiter.Release()
	}
	return c.Pool.WithFiles(ctx, ts[0], fn)
}

// ListDir lists a folder on one device ("" or "~": the home folder; "/"
// on Windows: the drives).
func (c *Connector) ListDir(ctx context.Context, d inventory.Device, path string, hidden bool) (string, []files.Entry, error) {
	var dir string
	var out []files.Entry
	err := c.withFiles(ctx, d, func(fc *files.Client) error {
		dir = path
		if dir == "" || dir == "~" {
			h, err := fc.Home(ctx)
			if err != nil {
				return err
			}
			dir = h
		}
		es, err := fc.List(ctx, dir, hidden)
		out = es
		return err
	})
	return dir, out, err
}

// ErrTooBig: the file is larger than the caller allows.
var ErrTooBig = errors.New("file too big")

// ReadFile downloads one file of at most max bytes and returns its bytes.
func (c *Connector) ReadFile(ctx context.Context, d inventory.Device, path string, max int64) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "rdmcp-read-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	local := filepath.Join(tmp, "f")
	err = c.withFiles(ctx, d, func(fc *files.Client) error {
		es, err := fc.List(ctx, fc.Parent(path), true)
		if err != nil {
			return err
		}
		base := fc.Base(path)
		found := false
		for _, e := range es {
			if strings.EqualFold(e.Name, base) && (e.Name == base || fc.Windows()) {
				if e.IsDir {
					return fmt.Errorf("%s is a folder", path)
				}
				if e.Size > max {
					return fmt.Errorf("%w: %s is %d bytes, more than %d", ErrTooBig, path, e.Size, max)
				}
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: no such file", path)
		}
		return fc.Download(ctx, path, local, files.TransferOptions{})
	})
	if err != nil {
		return nil, err
	}
	return os.ReadFile(local)
}

// TransferOptions say how files move to or from many devices.
type TransferOptions struct {
	ExecOptions
	Recursive    bool
	SkipExisting bool
}

// Push uploads local (a file, or with Recursive a folder) to remote on
// every device.
func (c *Connector) Push(ctx context.Context, devs []inventory.Device, local, remote string, o TransferOptions,
	onResult func(i int, it report.Item)) []report.Item {
	return c.fan(ctx, devs, o.ExecOptions, func(ctx context.Context, i int, t *rdclient.Target) fleet.Result {
		var sent int64
		err := c.transfer(ctx, t, o, func(fc *files.Client, opt files.TransferOptions) error {
			opt.Progress = func(p files.Progress) { sent = p.Done }
			return fc.Upload(ctx, local, remote, opt)
		})
		if err != nil {
			return failed(ctx, err)
		}
		return fleet.Result{Status: rdclient.StatusOK, Output: fmt.Sprintf("uploaded %d bytes to %s\n", sent, remote)}
	}, onResult)
}

// Pull downloads remote from every device into dir/<device ID>/.
func (c *Connector) Pull(ctx context.Context, devs []inventory.Device, remote, dir string, o TransferOptions,
	onResult func(i int, it report.Item)) []report.Item {
	return c.fan(ctx, devs, o.ExecOptions, func(ctx context.Context, i int, t *rdclient.Target) fleet.Result {
		into := filepath.Join(dir, devs[i].ID)
		if err := os.MkdirAll(into, 0o700); err != nil {
			return fleet.Result{Status: rdclient.StatusError, Err: err.Error()}
		}
		var got int64
		err := c.transfer(ctx, t, o, func(fc *files.Client, opt files.TransferOptions) error {
			opt.Progress = func(p files.Progress) { got = p.Done }
			return fc.Download(ctx, remote, into+string(filepath.Separator), opt)
		})
		if err != nil {
			return failed(ctx, err)
		}
		return fleet.Result{Status: rdclient.StatusOK, Output: fmt.Sprintf("downloaded %d bytes into %s\n", got, into)}
	}, onResult)
}

func (c *Connector) transfer(ctx context.Context, t *rdclient.Target, o TransferOptions,
	fn func(fc *files.Client, opt files.TransferOptions) error) error {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return c.Pool.WithFiles(tctx, t, func(fc *files.Client) error {
		return fn(fc, files.TransferOptions{Recursive: o.Recursive, SkipExisting: o.SkipExisting, ShowHidden: true})
	})
}

func failed(ctx context.Context, err error) fleet.Result {
	switch {
	case ctx.Err() != nil:
		return fleet.Result{Status: rdclient.StatusCancelled, Err: "cancelled"}
	case errors.Is(err, context.DeadlineExceeded):
		return fleet.Result{Status: rdclient.StatusTimeout, Err: err.Error()}
	}
	return fleet.Fail(err)
}
