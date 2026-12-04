// Package server is RdMCP's MCP server: the tools an agent calls to see and
// act on the fleet. Every call is journaled before it returns; a journal
// that cannot be written fails the call.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/jobs"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/report"
	"github.com/bropines/rdmcp/pkg/runbook"
	"github.com/bropines/rdmcp/pkg/targets"
)

// Server holds what the tools need.
type Server struct {
	Version   string
	Inventory *inventory.Inventory
	Resolver  *targets.Resolver
	Snapshots *targets.Snapshots
	Policy    *policy.Policy
	Audit     *audit.Log
	Jobs      *jobs.Manager
	Logger    *slog.Logger
	// ReplyBudget is the characters of device output in one reply.
	ReplyBudget int
	// Exec reaches devices; nil: action tools refuse.
	Exec Executor
	// Facts keeps collected facts (nil: facts_collect refuses).
	Facts *facts.Store
	// Screen takes screenshots; nil: Exec, when it can.
	Screen Screener
	// FleetScreen takes fleet_screenshot shots; nil: Exec, if it can.
	FleetScreen FleetScreener
	// Filer moves files; nil: Exec, when it can.
	Filer Filer
	// Files are the outbox and inbox of fleet_push and fleet_pull.
	Files Files
	// Forwarder opens port forwardings; nil: Exec, when it can.
	Forwarder Forwarder
	// WatchDir holds the watch reports (watch_report reads latest.json).
	WatchDir string
	// Runbooks are the named scripts runbook_run may run.
	Runbooks runbook.Set
	Limits   Limits
	// Approver asks a human to approve an action and names who did; nil:
	// MCP elicitation. It must never be answerable by the agent itself.
	Approver func(ctx context.Context, message string) (approvedBy string, err error)
	// PanelApprovals asks RD Panel when the client cannot ask its user
	// (ApprovalMode auto) or always (panel).
	PanelApprovals PanelApprovals
	ApprovalMode   string
	// PanelPendingPath keeps the panel requests still waiting for a
	// decision, so a restart (or another rdmcp process on the same config)
	// picks them up instead of asking again. Empty: memory only.
	PanelPendingPath string

	fwd forwards

	approvalMu sync.Mutex
	approvals  map[string]pendingApproval // request state → pending
	// panel approvals asked, by the arguments' hash
	panelApprovals map[string]panelPending
	Now            func() time.Time
}

const instructions = `RdMCP gives you a fleet of office computers reached through RustDesk.

Start with fleet_summary, then fleet_devices or device_get. Devices are chosen
with selectors: space = AND, comma = OR inside a key, "-" = NOT, e.g.
  group:"Бухгалтерия" os:windows online      tag:kassa,sklad -id:123
  version:<1.4  seen:>7d  fact:disk_free_pct<10  @saved-set  all
Actions on several devices run on a snapshot: call targets_resolve first and
pass its snapshot_id, so the devices cannot change between preview and run.

Access is read-only unless the operator's policy grants more, and both the
local policy and the panel account must allow an action. Mass and dangerous
actions need a human approval that you cannot give yourself. Every call is
journaled. Passwords are never shown to you.`

// MCP builds the MCP server with the tools the policy allows.
func (s *Server) MCP() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "rdmcp", Title: "RdMCP: RustDesk fleet", Version: s.Version},
		&mcp.ServerOptions{Instructions: instructions, Logger: s.Logger})
	ro := func(title string) *mcp.ToolAnnotations {
		return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, OpenWorldHint: ptr(true)}
	}
	mcp.AddTool(srv, &mcp.Tool{Name: "fleet_summary", Annotations: ro("Fleet summary"),
		Description: "Counts of devices by online state, OS, group and RustDesk version, and the problems worth a look: long offline, outdated client, registered with the panel but not with the server, no stored password."},
		s.toolSummary)
	mcp.AddTool(srv, &mcp.Tool{Name: "fleet_devices", Annotations: ro("List devices"),
		Description: "Devices matching a selector (default all), one compact row each."},
		s.toolDevices)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_get", Annotations: ro("Device details"),
		Description: "Everything known about one device (ID, alias or hostname) and what you may do on it."},
		s.toolDevice)
	mcp.AddTool(srv, &mcp.Tool{Name: "targets_resolve", Annotations: ro("Resolve targets"),
		Description: "Match selectors and freeze the result as a snapshot. Actions on several devices take its snapshot_id. Reports how many devices each access level allows."},
		s.toolResolve)
	mcp.AddTool(srv, &mcp.Tool{Name: "job_list", Annotations: ro("List jobs"),
		Description: "Fan-out jobs of this session, newest first."}, s.toolJobList)
	mcp.AddTool(srv, &mcp.Tool{Name: "job_results", Annotations: ro("Job results"),
		Description: "Progress and aggregated results of a job: a tally, a status table and identical outputs grouped. Pass device to get that device's full output."},
		s.toolJobResults)
	mcp.AddTool(srv, &mcp.Tool{Name: "job_cancel", Annotations: &mcp.ToolAnnotations{Title: "Cancel a job",
		IdempotentHint: true}, Description: "Stop a running job; devices not started yet are skipped."},
		s.toolJobCancel)
	mcp.AddTool(srv, &mcp.Tool{Name: "fleet_exec", Annotations: &mcp.ToolAnnotations{Title: "Run a command",
		DestructiveHint: ptr(true), OpenWorldHint: ptr(true)},
		Description: "Run a shell command on one device or on a snapshot's devices (PowerShell on Windows, sh on Linux and macOS; Android and iOS have no terminal). Give windows/posix for per-OS commands. Needs the exec level; many devices or a policy rule ask a human to approve first. Returns aggregated results, or a job_id if still running."},
		s.toolExec)
	mcp.AddTool(srv, &mcp.Tool{Name: "facts_collect", Annotations: &mcp.ToolAnnotations{Title: "Collect facts",
		IdempotentHint: true, OpenWorldHint: ptr(true)},
		Description: "Run the built-in read-only probe on one device or a snapshot: disk and memory free, uptime, pending reboot, signed-in user, OS version. Facts are kept and usable in selectors as fact:NAME<op>VALUE (fact:disk_free_pct<10) and shown by device_get. Needs runbook:facts or exec."},
		s.toolFacts)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_screenshot", Annotations: &mcp.ToolAnnotations{Title: "Screenshot",
		ReadOnlyHint: true, OpenWorldHint: ptr(true)},
		Description: "A PNG of one device's screen, taken by the device through a view-only session (no input, no clipboard, no files). Needs the screen level; the person at the device sees a connection. RustDesk 1.5.3+; iOS cannot be viewed."},
		s.toolScreenshot)
	mcp.AddTool(srv, &mcp.Tool{Name: "fleet_screenshot", Annotations: &mcp.ToolAnnotations{Title: "Screenshots of many devices",
		ReadOnlyHint: true, OpenWorldHint: ptr(true)},
		Description: "Screenshots of a snapshot's devices (or one device), saved as PNG in files/inbox/<time>-screens/<device ID>.png; with up to 4 devices they are also shown in the reply, scaled down. Needs the screen level on every device; more devices than the approval threshold need a human's approval. Devices not reached (offline, timeout) are retried. iOS cannot be viewed."},
		s.toolFleetScreenshot)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_list_dir", Annotations: ro("List a folder"),
		Description: "List a folder on one device through RustDesk file transfer (works on Android too). Needs the write level (file transfer)."},
		s.toolListDir)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_read_file", Annotations: ro("Read a file"),
		Description: "Read one text file from a device (default up to 256 KiB, UTF-8 or UTF-16). Binary files are reported by size and hash. Needs the write level (file transfer)."},
		s.toolReadFile)
	mcp.AddTool(srv, &mcp.Tool{Name: "fleet_push", Annotations: &mcp.ToolAnnotations{Title: "Upload files",
		DestructiveHint: ptr(true), OpenWorldHint: ptr(true)},
		Description: "Upload a file or folder from the outbox folder of the rdmcp machine, or a given text, to one device or a snapshot's devices. Overwrites unless skip_existing. Needs the write level; many devices ask a human to approve."},
		s.toolPush)
	mcp.AddTool(srv, &mcp.Tool{Name: "fleet_pull", Annotations: &mcp.ToolAnnotations{Title: "Download files",
		OpenWorldHint: ptr(true)},
		Description: "Download a file or folder from one device or a snapshot's devices into the inbox folder of the rdmcp machine, one subfolder per device. Needs the write level."},
		s.toolPull)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_forward_open", Annotations: &mcp.ToolAnnotations{Title: "Open a port forwarding",
		OpenWorldHint: ptr(true)},
		Description: "Tunnel a TCP port as seen from one device (the device itself, or a printer or router on its LAN) to a loopback port on the rdmcp machine, for a limited time. Then use the local address (curl, a browser). Needs the forward level."},
		s.toolForwardOpen)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_forward_list", Annotations: ro("List port forwardings"),
		Description: "Open port forwardings and when they close."}, s.toolForwardList)
	mcp.AddTool(srv, &mcp.Tool{Name: "device_forward_close", Annotations: &mcp.ToolAnnotations{Title: "Close a port forwarding",
		IdempotentHint: true}, Description: "Close a port forwarding now."}, s.toolForwardClose)
	mcp.AddTool(srv, &mcp.Tool{Name: "watch_report", Annotations: ro("Fleet watch report"),
		Description: "The latest report of rdmcp watch: which devices have a full disk, a pending reboot, long uptime, long offline or an old RustDesk. Start here when asked what needs attention."},
		s.toolWatchReport)
	mcp.AddTool(srv, &mcp.Tool{Name: "runbook_list", Annotations: ro("List runbooks"),
		Description: "The runbooks: named, reviewed scripts with typed parameters. Prefer them to fleet_exec: a policy may grant runbook:NAME where it grants no exec."},
		s.toolRunbookList)
	mcp.AddTool(srv, &mcp.Tool{Name: "runbook_run", Annotations: &mcp.ToolAnnotations{Title: "Run a runbook",
		DestructiveHint: ptr(true), OpenWorldHint: ptr(true)},
		Description: "Run a runbook on one device or a snapshot's devices with checked parameters. Needs runbook:NAME (or exec). Dangerous runbooks (reboot) and many devices ask a human to approve first; polite mode skips devices a person is using unless the runbook only reads."},
		s.toolRunbookRun)
	return srv
}

func ptr[T any](v T) *T { return &v }

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// journal writes an audit record; a failure fails the call.
func (s *Server) journal(ctx context.Context, req *mcp.CallToolRequest, r audit.Record) error {
	if s.Audit == nil {
		return nil
	}
	if r.Tool == "" && req != nil {
		r.Tool = req.Params.Name
	}
	if r.Args == nil && req != nil && len(req.Params.Arguments) > 0 {
		var m map[string]any
		if json.Unmarshal(req.Params.Arguments, &m) == nil {
			r.Args = m
		}
	}
	if r.Actor == "" {
		r.Actor = actor(req)
	}
	if r.Decision == "" {
		r.Decision = audit.Allow
	}
	if r.Level == "" {
		r.Level = string(policy.Read)
	}
	if err := s.Audit.Write(r); err != nil {
		return fmt.Errorf("refused: the audit journal cannot be written (%v)", err)
	}
	return nil
}

func (s *Server) view(ctx context.Context) (*inventory.View, error) {
	v, err := s.Inventory.View(ctx)
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	return v, nil
}

func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

// --- fleet_summary

type summaryIn struct {
	Targets string `json:"targets,omitempty" jsonschema:"selector to summarize (default: all devices)"`
	// OfflineDays marks devices not seen for this many days (default 7).
	OfflineDays int `json:"offline_days,omitempty" jsonschema:"days without being seen that count as a problem (default 7)"`
}

type facet struct {
	Value string `json:"value"`
	N     int    `json:"n"`
}

type problem struct {
	Kind    string   `json:"kind"`
	N       int      `json:"n"`
	Devices []string `json:"devices"` // up to 25 names
}

type summaryOut struct {
	Total     int                       `json:"total"`
	Online    int                       `json:"online"`
	Offline   int                       `json:"offline"`
	Unknown   int                       `json:"presence_unknown"`
	OS        []facet                   `json:"os"`
	Groups    []facet                   `json:"groups"`
	Versions  []facet                   `json:"versions"`
	Problems  []problem                 `json:"problems,omitempty"`
	FetchedAt time.Time                 `json:"fetched_at"`
	Errors    []inventory.ProviderError `json:"provider_errors,omitempty"`
}

func (s *Server) toolSummary(ctx context.Context, req *mcp.CallToolRequest, in summaryIn) (*mcp.CallToolResult, summaryOut, error) {
	v, err := s.view(ctx)
	if err != nil {
		return nil, summaryOut{}, err
	}
	devs := v.Devices
	if strings.TrimSpace(in.Targets) != "" {
		sel, err := s.Resolver.Select(v, in.Targets)
		if err != nil {
			return nil, summaryOut{}, err
		}
		devs = sel.Devices
	}
	if err := s.journal(ctx, req, audit.Record{}); err != nil {
		return nil, summaryOut{}, err
	}
	out := summarize(devs, in.OfflineDays, s.now())
	out.FetchedAt, out.Errors = v.FetchedAt, v.Errors
	return text(renderSummary(&out)), out, nil
}

func summarize(devs []inventory.Device, offlineDays int, now time.Time) summaryOut {
	if offlineDays <= 0 {
		offlineDays = 7
	}
	out := summaryOut{Total: len(devs)}
	osN, grpN, verN := map[string]int{}, map[string]int{}, map[string]int{}
	probs := map[string]*problem{}
	add := func(kind string, d *inventory.Device) {
		p := probs[kind]
		if p == nil {
			p = &problem{Kind: kind}
			probs[kind] = p
		}
		p.N++
		if len(p.Devices) < 25 {
			p.Devices = append(p.Devices, d.Name())
		}
	}
	newest := ""
	for _, d := range devs {
		if inventory.CompareVersions(d.ClientVersion, newest) > 0 {
			newest = d.ClientVersion
		}
	}
	for i := range devs {
		d := &devs[i]
		switch {
		case !d.Presence.Known:
			out.Unknown++
		case d.Presence.Online:
			out.Online++
		default:
			out.Offline++
		}
		osN[orDash(d.OSFamily)]++
		grpN[orDash(d.Group)]++
		verN[orDash(d.ClientVersion)]++
		if d.Presence.Known && !d.Presence.Online && d.Presence.LastSeen != nil &&
			now.Sub(*d.Presence.LastSeen) > time.Duration(offlineDays)*24*time.Hour {
			add(fmt.Sprintf("offline more than %d days", offlineDays), d)
		}
		if d.Presence.NotRegistered {
			add("heartbeats the panel but is not registered with hbbs (cannot be reached)", d)
		}
		if newest != "" && d.ClientVersion != "" && inventory.CompareMinor(d.ClientVersion, newest) < 0 {
			add("RustDesk older than "+newest, d)
		}
		if !d.HasPassword {
			add("no stored password: unattended access will fail", d)
		}
		if d.OSFamily == inventory.OSIOS {
			add("iOS cannot be controlled through RustDesk", d)
		}
	}
	out.OS, out.Groups, out.Versions = facets(osN), facets(grpN), facets(verN)
	for _, p := range probs {
		out.Problems = append(out.Problems, *p)
	}
	sortProblems(out.Problems)
	return out
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func renderSummary(o *summaryOut) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d devices: %d online, %d offline", o.Total, o.Online, o.Offline)
	if o.Unknown > 0 {
		fmt.Fprintf(&b, ", %d unknown", o.Unknown)
	}
	b.WriteString("\nOS: " + facetLine(o.OS))
	b.WriteString("\nGroups: " + facetLine(o.Groups))
	b.WriteString("\nRustDesk: " + facetLine(o.Versions))
	for _, p := range o.Problems {
		more := ""
		if p.N > len(p.Devices) {
			more = fmt.Sprintf(" … and %d more", p.N-len(p.Devices))
		}
		fmt.Fprintf(&b, "\n- %s: %d (%s%s)", p.Kind, p.N, strings.Join(p.Devices, ", "), more)
	}
	for _, e := range o.Errors {
		stale := ""
		if e.Stale {
			stale = " (showing its last good data)"
		}
		fmt.Fprintf(&b, "\nWARNING: %s failed: %s%s", e.Provider, e.Error, stale)
	}
	return b.String()
}

func facetLine(fs []facet) string {
	parts := make([]string, 0, len(fs))
	for i, f := range fs {
		if i == 12 {
			parts = append(parts, fmt.Sprintf("… %d more", len(fs)-12))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", f.Value, f.N))
	}
	return strings.Join(parts, ", ")
}

// --- fleet_devices

type devicesIn struct {
	Targets  string `json:"targets,omitempty" jsonschema:"selector (default all)"`
	Page     int    `json:"page,omitempty" jsonschema:"page number from 1"`
	PageSize int    `json:"page_size,omitempty" jsonschema:"rows per page, default 50, at most 200"`
}

type deviceRow struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	OS       string `json:"os,omitempty"`
	User     string `json:"user,omitempty"`
	Group    string `json:"group,omitempty"`
	Version  string `json:"version,omitempty"`
	Online   *bool  `json:"online,omitempty"`
	LastSeen string `json:"last_seen,omitempty"`
	Tags     string `json:"tags,omitempty"`
}

type devicesOut struct {
	Total   int         `json:"total"`
	Page    int         `json:"page"`
	Pages   int         `json:"pages"`
	Devices []deviceRow `json:"devices"`
}

func (s *Server) toolDevices(ctx context.Context, req *mcp.CallToolRequest, in devicesIn) (*mcp.CallToolResult, devicesOut, error) {
	v, err := s.view(ctx)
	if err != nil {
		return nil, devicesOut{}, err
	}
	sel := in.Targets
	if strings.TrimSpace(sel) == "" {
		sel = "all"
	}
	got, err := s.Resolver.Select(v, sel)
	if err != nil {
		return nil, devicesOut{}, err
	}
	if err := s.journal(ctx, req, audit.Record{}); err != nil {
		return nil, devicesOut{}, err
	}
	size := in.PageSize
	if size <= 0 {
		size = 50
	}
	size = min(size, 200)
	page := max(in.Page, 1)
	out := devicesOut{Total: len(got.Devices), Page: page, Pages: (len(got.Devices) + size - 1) / size,
		Devices: []deviceRow{}}
	lo := min((page-1)*size, len(got.Devices))
	hi := min(lo+size, len(got.Devices))
	now := s.now()
	var b strings.Builder
	fmt.Fprintf(&b, "%d devices (page %d of %d)\n| id | name | os | user | group | ver | online | seen | tags |\n|---|---|---|---|---|---|---|---|---|\n",
		out.Total, page, max(out.Pages, 1))
	for _, d := range got.Devices[lo:hi] {
		r := deviceRow{ID: d.ID, Name: d.Name(), OS: d.OSFamily, User: d.OSUser, Group: d.Group,
			Version: d.ClientVersion, Tags: strings.Join(d.Tags, ",")}
		if d.Presence.Known {
			r.Online = ptr(d.Presence.Online)
		}
		if d.Presence.LastSeen != nil {
			r.LastSeen = ago(now, *d.Presence.LastSeen)
		}
		out.Devices = append(out.Devices, r)
		online := "?"
		if r.Online != nil {
			online = map[bool]string{true: "yes", false: "no"}[*r.Online]
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", r.ID, r.Name, r.OS, r.User, r.Group,
			r.Version, online, r.LastSeen, r.Tags)
	}
	return text(b.String()), out, nil
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

// --- device_get

type deviceIn struct {
	Device string `json:"device" jsonschema:"RustDesk ID, alias or hostname"`
}

type deviceOut struct {
	Device inventory.Device `json:"device"`
	Access policy.Effective `json:"access"`
	Facts  *deviceFacts     `json:"facts,omitempty"`
}

func (s *Server) toolDevice(ctx context.Context, req *mcp.CallToolRequest, in deviceIn) (*mcp.CallToolResult, deviceOut, error) {
	v, err := s.view(ctx)
	if err != nil {
		return nil, deviceOut{}, err
	}
	d, err := findDevice(v, in.Device)
	if err != nil {
		return nil, deviceOut{}, err
	}
	if err := s.journal(ctx, req, audit.Record{Targets: []string{d.ID}}); err != nil {
		return nil, deviceOut{}, err
	}
	return nil, deviceOut{Device: d, Access: s.Policy.EffectiveFor(&d), Facts: s.factsOf(d.ID)}, nil
}

// findDevice finds one device by ID, alias or hostname (case-insensitive).
func findDevice(v *inventory.View, ref string) (inventory.Device, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return inventory.Device{}, errors.New("device is required")
	}
	if d, ok := v.Device(strings.ReplaceAll(ref, " ", "")); ok {
		return d, nil
	}
	var hits []inventory.Device
	for _, d := range v.Devices {
		if strings.EqualFold(d.Alias, ref) || strings.EqualFold(d.Hostname, ref) {
			hits = append(hits, d)
		}
	}
	switch len(hits) {
	case 0:
		return inventory.Device{}, fmt.Errorf("no device %q in the inventory", ref)
	case 1:
		return hits[0], nil
	}
	ids := make([]string, len(hits))
	for i, d := range hits {
		ids[i] = d.ID
	}
	return inventory.Device{}, fmt.Errorf("%q names %d devices (%s): use the ID", ref, len(hits), strings.Join(ids, ", "))
}

// --- targets_resolve

type resolveIn struct {
	Targets []string `json:"targets" jsonschema:"one or more selectors; a device matching any of them is included"`
}

type resolveOut struct {
	targets.Snapshot
	Online   int            `json:"online"`
	Offline  int            `json:"offline"`
	Unknown  int            `json:"presence_unknown"`
	Allowed  map[string]int `json:"allowed_by_level"` // level → devices allowed
	Preview  []string       `json:"preview"`          // first names
	Approval string         `json:"approval,omitempty"`
}

func (s *Server) toolResolve(ctx context.Context, req *mcp.CallToolRequest, in resolveIn) (*mcp.CallToolResult, resolveOut, error) {
	v, err := s.view(ctx)
	if err != nil {
		return nil, resolveOut{}, err
	}
	sel, err := s.Resolver.Select(v, in.Targets...)
	if err != nil {
		return nil, resolveOut{}, err
	}
	snap := s.Snapshots.Put(sel)
	out := resolveOut{Snapshot: *snap, Allowed: map[string]int{}}
	for i := range sel.Devices {
		d := &sel.Devices[i]
		switch {
		case !d.Presence.Known:
			out.Unknown++
		case d.Presence.Online:
			out.Online++
		default:
			out.Offline++
		}
		for _, l := range s.Policy.EffectiveFor(d).Levels {
			out.Allowed[string(l)]++
		}
		if len(out.Preview) < 50 {
			out.Preview = append(out.Preview, d.Name())
		}
	}
	max := s.Policy.MaxTargetsWithoutApproval
	if max <= 0 {
		max = policy.DefaultMaxTargets
	}
	if len(sel.Devices) > max {
		out.Approval = fmt.Sprintf("an action other than read on these %d devices needs a human approval (more than %d)", len(sel.Devices), max)
	}
	if err := s.journal(ctx, req, audit.Record{Targets: snap.IDs, Snapshot: snap.ID}); err != nil {
		return nil, resolveOut{}, err
	}
	return nil, out, nil
}

// --- jobs

type jobListIn struct{}

type jobListOut struct {
	Jobs []jobs.Progress `json:"jobs"`
}

func (s *Server) toolJobList(ctx context.Context, req *mcp.CallToolRequest, _ jobListIn) (*mcp.CallToolResult, jobListOut, error) {
	return nil, jobListOut{Jobs: s.Jobs.List()}, nil
}

type jobResultsIn struct {
	Job    string `json:"job_id"`
	Device string `json:"device,omitempty" jsonschema:"ID or name of one device to get its full output"`
	Wait   int    `json:"wait_seconds,omitempty" jsonschema:"wait up to this long for the job to finish (max 60)"`
}

type jobResultsOut struct {
	jobs.Progress
	Report *report.Report `json:"report,omitempty"`
	Item   *report.Item   `json:"item,omitempty"`
	Output string         `json:"output,omitempty"`
}

func (s *Server) toolJobResults(ctx context.Context, req *mcp.CallToolRequest, in jobResultsIn) (*mcp.CallToolResult, jobResultsOut, error) {
	j, err := s.Jobs.Get(in.Job)
	if err != nil {
		return nil, jobResultsOut{}, err
	}
	if in.Wait > 0 {
		j.Wait(ctx, time.Duration(min(in.Wait, 60))*time.Second)
	}
	out := jobResultsOut{Progress: j.Progress()}
	if in.Device != "" {
		it, ok := j.Item(in.Device)
		if !ok {
			return nil, out, fmt.Errorf("device %q is not part of job %s", in.Device, j.ID)
		}
		out.Item, out.Output = &it, it.Output
		return text(fmt.Sprintf("%s: %s\n%s", it.ID, it.Status, it.Output)), out, nil
	}
	rep := report.Build(j.Items(), report.Options{Budget: s.ReplyBudget})
	out.Report = rep
	head := fmt.Sprintf("job %s (%s): %s, %d of %d finished\n", j.ID, j.Spec.Summary, out.State, out.Finished, out.Total)
	return text(head + rep.Text()), out, nil
}

type jobCancelIn struct {
	Job string `json:"job_id"`
}

type jobCancelOut struct {
	jobs.Progress
}

func (s *Server) toolJobCancel(ctx context.Context, req *mcp.CallToolRequest, in jobCancelIn) (*mcp.CallToolResult, jobCancelOut, error) {
	j, err := s.Jobs.Get(in.Job)
	if err != nil {
		return nil, jobCancelOut{}, err
	}
	if err := s.journal(ctx, req, audit.Record{Job: j.ID, Targets: j.Spec.Devices}); err != nil {
		return nil, jobCancelOut{}, err
	}
	j.Cancel()
	j.Wait(ctx, 5*time.Second)
	return nil, jobCancelOut{Progress: j.Progress()}, nil
}
