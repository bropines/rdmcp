package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/jobs"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/report"
)

// Executor runs commands on devices (connect.Connector in the binary).
type Executor interface {
	Exec(ctx context.Context, devs []inventory.Device, cmds []string, o connect.ExecOptions,
		onResult func(i int, it report.Item)) []report.Item
}

// Limits bound what one action call may ask for.
type Limits struct {
	ExecTimeout    time.Duration // default per-device timeout (60 s)
	MaxExecTimeout time.Duration // the most a call may ask for (10 min)
	Parallel       int           // devices at a time per job (8)
	MaxOutput      int           // bytes kept per device (256 KiB)
}

func (l Limits) timeout(asked int) time.Duration {
	def, most := l.ExecTimeout, l.MaxExecTimeout
	if def <= 0 {
		def = 60 * time.Second
	}
	if most <= 0 {
		most = 10 * time.Minute
	}
	d := def
	if asked > 0 {
		d = time.Duration(asked) * time.Second
	}
	return min(d, most)
}

// --- fleet_exec

type execIn struct {
	Snapshot string `json:"snapshot_id,omitempty" jsonschema:"snapshot from targets_resolve; required for more than one device"`
	Device   string `json:"device,omitempty" jsonschema:"one device (ID, alias or hostname) instead of a snapshot"`
	Command  string `json:"command,omitempty" jsonschema:"command for every device (PowerShell on Windows, sh elsewhere)"`
	Windows  string `json:"windows,omitempty" jsonschema:"command for Windows devices, in place of command"`
	Posix    string `json:"posix,omitempty" jsonschema:"command for Linux and macOS devices, in place of command"`
	Timeout  int    `json:"timeout_seconds,omitempty" jsonschema:"per device, login included"`
	Parallel int    `json:"parallel,omitempty" jsonschema:"devices at a time"`
	Canary   int    `json:"canary,omitempty" jsonschema:"run on this many devices first and on the rest only if all of them succeeded"`
	StopPct  int    `json:"stop_on_fail_pct,omitempty" jsonschema:"start no more devices once more than this percentage failed"`
	Wait     *int   `json:"wait_seconds,omitempty" jsonschema:"wait this long for results before returning the job id (default 30, max 60)"`
	Force    bool   `json:"force,omitempty" jsonschema:"run even where polite mode would skip a device a person is using; needs a human approval"`
}

type execOut struct {
	jobs.Progress
	Denied  []policy.Denial `json:"denied,omitempty"`
	Report  *report.Report  `json:"report,omitempty"`
	Approve string          `json:"approved_by,omitempty"`
}

// command picks the command for a device's OS; "" with a reason when none.
func (in *execIn) command(d *inventory.Device) (string, string) {
	switch d.OSFamily {
	case inventory.OSAndroid, inventory.OSIOS:
		return "", "RustDesk has no terminal on " + d.OSFamily
	case inventory.OSWindows:
		if in.Windows != "" {
			return in.Windows, ""
		}
	case inventory.OSLinux, inventory.OSMacOS:
		if in.Posix != "" {
			return in.Posix, ""
		}
	}
	if in.Command != "" {
		return in.Command, ""
	}
	return "", "no command given for " + orDash(d.OSFamily) + " devices"
}

func (in *execIn) summary() string {
	var parts []string
	if in.Command != "" {
		parts = append(parts, in.Command)
	}
	if in.Windows != "" {
		parts = append(parts, "windows: "+in.Windows)
	}
	if in.Posix != "" {
		parts = append(parts, "posix: "+in.Posix)
	}
	return strings.Join(parts, " | ")
}

func (s *Server) toolExec(ctx context.Context, req *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, execOut, error) {
	if in.Command == "" && in.Windows == "" && in.Posix == "" {
		return nil, execOut{}, errors.New("give command, or windows and/or posix")
	}
	t, err := s.actionTargets(ctx, in.Snapshot, in.Device)
	if err != nil {
		return nil, execOut{}, err
	}
	return s.runAction(ctx, req, action{
		tool: "fleet_exec", level: policy.Exec, summary: "exec: " + in.summary(), targets: t,
		command: in.command,
		opts: connect.ExecOptions{Timeout: s.Limits.timeout(in.Timeout), Parallel: in.Parallel,
			Canary: in.Canary, StopOnFail: float64(in.StopPct)},
		wait: in.Wait, force: in.Force, changes: true,
	})
}

// action is a command run on devices through the policy gate.
type action struct {
	tool, summary string
	level         policy.Level
	runbook       string
	targets       *actionSet
	// command gives a device's command, or "" and why it is skipped.
	command func(d *inventory.Device) (cmd, skip string)
	opts    connect.ExecOptions
	// post rewrites the items when the run ends (before the journal).
	post func(items []report.Item) []report.Item
	wait *int
	// force skips polite mode (after a human approval).
	force bool
	// noPolite: the action only reads; polite mode guards changes.
	noPolite bool
	// changes: the action changes devices; maintenance windows apply.
	changes bool
	// why: reasons a human must approve, whatever the policy says.
	why []string
	// run replaces Exec (file transfers); command then only says which
	// devices take part.
	run func(ctx context.Context, devs []inventory.Device, o connect.ExecOptions, onResult func(int, report.Item)) []report.Item
	// done runs once the action ends or is refused.
	done func()
	// extra adds lines to the reply after the report.
	extra func(job *jobs.Job) string
}

// runAction authorizes an action, starts it as a job, journals it and
// waits a while for its results.
func (s *Server) runAction(ctx context.Context, req *mcp.CallToolRequest, a action) (*mcp.CallToolResult, execOut, error) {
	started := false // the job owns a.done once it starts
	defer func() {
		if !started && a.done != nil {
			a.done()
		}
	}()
	if s.Exec == nil {
		return nil, execOut{}, errors.New("devices cannot be reached: no RustDesk server profile is configured (see `rdmcp check`)")
	}
	t := a.targets
	var devs []inventory.Device
	var cmds []string
	denied := t.denied
	for i := range t.devices {
		d := &t.devices[i]
		cmd, why := a.command(d)
		if cmd == "" {
			denied = append(denied, policy.Denial{Device: d.ID, Reason: why})
			continue
		}
		devs, cmds = append(devs, *d), append(cmds, cmd)
	}
	devs, cmds, mdenied, mwhy := s.maintenance(a, devs, cmds)
	denied = append(denied, mdenied...)
	a.why = append(a.why, mwhy...)
	g, ask, err := s.authorize(ctx, req, gate{level: a.level, runbook: a.runbook, devices: devs,
		summary: a.summary, snapshot: t.snapshot, denied: denied, why: append(a.forceWhy(s.Policy, devs), a.why...)})
	if err != nil {
		return nil, execOut{}, err
	}
	if ask != nil {
		return ask, execOut{}, nil
	}
	// Keep the commands of the devices the policy allowed, in order.
	keep := map[string]bool{}
	for _, id := range g.allowed {
		keep[id] = true
	}
	var runDevs []inventory.Device
	var runCmds []string
	ids, names := []string{}, []string{}
	for i, d := range devs {
		if keep[d.ID] {
			runDevs, runCmds = append(runDevs, d), append(runCmds, s.politeWrap(a, &d, cmds[i]))
			ids, names = append(ids, d.ID), append(names, d.Name())
		}
	}

	opts := a.opts
	if opts.Timeout <= 0 {
		opts.Timeout = s.Limits.timeout(0)
	}
	if opts.Parallel <= 0 {
		opts.Parallel = s.Limits.Parallel
	}
	opts.MaxOutput = s.Limits.MaxOutput
	spec := jobs.Spec{Tool: a.tool, Summary: a.summary, Selector: t.selector, Snapshot: t.snapshot,
		Devices: ids, Names: names}
	ready := make(chan *jobs.Job, 1)
	job, err := s.Jobs.Start(spec, func(ctx context.Context, onResult func(int, report.Item)) []report.Item {
		start := s.now()
		var items []report.Item
		if a.run != nil {
			items = a.run(ctx, runDevs, opts, onResult)
		} else {
			items = s.Exec.Exec(ctx, runDevs, runCmds, opts, onResult)
		}
		if a.done != nil {
			a.done()
		}
		items = markBusy(items)
		if a.post != nil {
			items = a.post(items)
		}
		s.journalResults(req, a.tool, a.level, <-ready, t.snapshot, items, s.now().Sub(start))
		return items
	})
	if err != nil {
		return nil, execOut{}, err
	}
	ready <- job
	started = true
	if err := s.journal(ctx, req, audit.Record{Targets: ids, Snapshot: t.snapshot, Level: string(a.level),
		ApprovedBy: g.approvedBy, Job: job.ID, Reason: g.reason()}); err != nil {
		job.Cancel()
		return nil, execOut{}, err
	}

	wait := 30
	if a.wait != nil {
		wait = max(0, min(*a.wait, 60))
	}
	if wait > 0 {
		job.Wait(ctx, time.Duration(wait)*time.Second)
	}
	out := execOut{Progress: job.Progress(), Denied: g.denied, Approve: g.approvedBy}
	rep := report.Build(job.Items(), report.Options{Budget: s.ReplyBudget})
	out.Report = rep
	var b strings.Builder
	fmt.Fprintf(&b, "job %s (%s): %s, %d of %d finished\n", job.ID, a.summary, out.State, out.Finished, out.Total)
	if out.State == jobs.Running {
		b.WriteString("Still running: call job_results with this job_id (wait_seconds to wait).\n")
	}
	writeDenied(&b, g.denied)
	b.WriteString(rep.Text())
	if a.extra != nil && out.State != jobs.Running {
		b.WriteString(a.extra(job))
	}
	return text(b.String()), out, nil
}

func writeDenied(b *strings.Builder, ds []policy.Denial) {
	if len(ds) == 0 {
		return
	}
	fmt.Fprintf(b, "Skipped %d device(s):\n", len(ds))
	for i, d := range ds {
		if i == 20 {
			fmt.Fprintf(b, "  … and %d more\n", len(ds)-i)
			break
		}
		fmt.Fprintf(b, "  %s: %s\n", d.Device, d.Reason)
	}
}

// journalResults writes the per-device outcome once a job ends.
func (s *Server) journalResults(req *mcp.CallToolRequest, tool string, level policy.Level, job *jobs.Job,
	snapshot string, items []report.Item, took time.Duration) {
	if s.Audit == nil {
		return
	}
	r := audit.Record{Tool: tool, Level: string(level), Snapshot: snapshot, Decision: audit.Allow,
		Reason: "results", DurationMS: took.Milliseconds(), Actor: actor(req)}
	if job != nil {
		r.Job = job.ID
	}
	for _, it := range items {
		dr := audit.DeviceResult{Device: it.ID, Status: it.Status, ExitCode: it.ExitCode, DurationMS: it.Duration.Milliseconds()}
		dr.OutputDigest([]byte(it.Output))
		r.Results = append(r.Results, dr)
		r.Targets = append(r.Targets, it.ID)
	}
	if err := s.Audit.Write(r); err != nil && s.Logger != nil {
		s.Logger.Error("audit journal: results not written", "job", r.Job, "err", err)
	}
}
