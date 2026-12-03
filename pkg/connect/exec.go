package connect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/term"

	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/report"
)

// ExecOptions say how a command runs on many devices.
type ExecOptions struct {
	Timeout    time.Duration // per device, login included (default 60 s)
	Parallel   int           // devices at a time (default 8)
	Canary     int           // run on the first Canary devices first
	StopOnFail float64       // stop starting devices once more than this % failed
	MaxOutput  int           // bytes kept per device (default 256 KiB)
}

// Exec runs cmds[i] on devs[i] and returns one item per device, in order.
// onResult is called as each device finishes, from several goroutines.
func (c *Connector) Exec(ctx context.Context, devs []inventory.Device, cmds []string, o ExecOptions,
	onResult func(i int, it report.Item)) []report.Item {
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	items := make([]report.Item, len(devs))
	ts, err := c.Targets(ctx, devs)
	if err != nil {
		for i, d := range devs {
			items[i] = toItem(d, fleet.Result{ID: d.ID, Status: rdclient.Classify(err), Err: err.Error()})
			if onResult != nil {
				onResult(i, items[i])
			}
		}
		return items
	}
	byID := make(map[string]int, len(devs))
	for i, t := range ts {
		byID[t.ID] = i
	}
	job := func(ctx context.Context, t *rdclient.Target) fleet.Result {
		i := byID[t.ID]
		return c.execOne(ctx, t, cmds[i], o)
	}
	rs := fleet.Run(ctx, c.Client, ts, Online(devs), fleet.Options{
		Parallel: o.Parallel, Canary: o.Canary, StopOnFail: o.StopOnFail, SkipOffline: true, Limiter: c.Limiter,
	}, job, func(i int, r fleet.Result) {
		if onResult != nil {
			onResult(i, toItem(devs[i], r))
		}
	})
	for i, r := range rs {
		items[i] = toItem(devs[i], r)
	}
	return items
}

func (c *Connector) execOne(ctx context.Context, t *rdclient.Target, cmd string, o ExecOptions) fleet.Result {
	ectx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	res, err := c.Pool.Run(ectx, t, term.ExecOptions{Command: cmd, MaxOutput: o.MaxOutput})
	r := fleet.Result{Output: res.Output, Truncated: res.Truncated, OutputBytes: res.OutputBytes}
	switch {
	case ctx.Err() != nil:
		r.Status, r.Err = rdclient.StatusCancelled, "cancelled"
	case res.TimedOut || err != nil && errors.Is(ectx.Err(), context.DeadlineExceeded):
		r.Status, r.Err = rdclient.StatusTimeout, fmt.Sprintf("did not finish within %s", o.Timeout)
	case err != nil:
		f := fleet.Fail(err)
		r.Status, r.Err = f.Status, f.Err
	case !res.ExitKnown:
		// Windows: RustDesk reports no exit code.
		r.Status = rdclient.StatusOK
	default:
		code := res.ExitCode
		r.ExitCode = &code
		r.Status = rdclient.StatusOK
		if code != 0 {
			r.Status = rdclient.StatusExitNonzero
		}
	}
	return r
}

func toItem(d inventory.Device, r fleet.Result) report.Item {
	it := report.Item{ID: d.ID, Name: d.Name(), Status: string(r.Status), Severity: r.Status.Severity(),
		ExitCode: r.ExitCode, Output: r.Output, Truncated: r.Truncated, Error: r.Err, Duration: r.Duration}
	for _, s := range []string{d.ID, d.Alias, d.Hostname} {
		if len(s) >= 3 {
			it.Mask = append(it.Mask, s)
		}
	}
	return it
}
