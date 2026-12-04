package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/jobs"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/report"
)

// FactsRunbook is the runbook name of the built-in probes: a rule granting
// runbook:facts allows facts_collect and nothing else.
const FactsRunbook = "facts"

type factsIn struct {
	Snapshot string `json:"snapshot_id,omitempty" jsonschema:"snapshot from targets_resolve; required for more than one device"`
	Device   string `json:"device,omitempty" jsonschema:"one device (ID, alias or hostname) instead of a snapshot"`
	Timeout  int    `json:"timeout_seconds,omitempty" jsonschema:"per device, login included"`
	Wait     *int   `json:"wait_seconds,omitempty" jsonschema:"wait this long for results before returning the job id (default 30, max 60)"`
}

// factsShown are the facts the reply's table shows, in order.
var factsShown = []string{"disk_free_pct", "mem_free_pct", "uptime_hours", "pending_reboot", "user", "os_version"}

func (s *Server) toolFacts(ctx context.Context, req *mcp.CallToolRequest, in factsIn) (*mcp.CallToolResult, execOut, error) {
	if s.Facts == nil {
		return nil, execOut{}, errors.New("facts are not kept by this server")
	}
	t, err := s.actionTargets(ctx, in.Snapshot, in.Device)
	if err != nil {
		return nil, execOut{}, err
	}
	return s.runAction(ctx, req, action{noPolite: true,
		tool: "facts_collect", level: policy.Runbook, runbook: FactsRunbook,
		summary: "facts: built-in read-only probe", targets: t,
		command: func(d *inventory.Device) (string, string) {
			c, ok := facts.Command(d.OSFamily)
			if !ok {
				return "", "no probe for " + orDash(d.OSFamily) + " devices (no terminal)"
			}
			return c, ""
		},
		opts: connect.ExecOptions{Timeout: s.Limits.timeout(in.Timeout)},
		post: s.storeFacts,
		wait: in.Wait,
		extra: func(j *jobs.Job) string {
			return s.factsTable(j.Spec.Devices, j.Spec.Names)
		},
	})
}

// storeFacts parses each device's probe output, keeps the facts and
// replaces the output with a one-line digest (so outputs cluster).
func (s *Server) storeFacts(items []report.Item) []report.Item {
	got := map[string]map[string]string{}
	for i := range items {
		it := &items[i]
		if it.Status != "ok" {
			continue
		}
		f := facts.Parse(it.Output)
		if len(f) == 0 {
			it.Status, it.Severity, it.Error = "error", 3, "the probe printed no facts"
			continue
		}
		got[it.ID] = f
		it.Output = fmt.Sprintf("%d facts collected\n", len(f))
		it.Truncated = false
	}
	if err := s.Facts.Put(s.now(), got); err != nil && s.Logger != nil {
		s.Logger.Error("facts not saved", "err", err)
	}
	return items
}

func (s *Server) factsTable(ids, names []string) string {
	var b strings.Builder
	rows := 0
	for i, id := range ids {
		f := s.Facts.Get(id)
		if f == nil {
			continue
		}
		if rows == 0 {
			b.WriteString("\nfacts (filter with fact:NAME<op>VALUE, e.g. fact:disk_free_pct<10):\n")
			b.WriteString("| device | " + strings.Join(factsShown, " | ") + " |\n")
			b.WriteString("|" + strings.Repeat(" --- |", len(factsShown)+1) + "\n")
		}
		if rows == 50 {
			fmt.Fprintf(&b, "… more in device_get\n")
			break
		}
		rows++
		name := id
		if i < len(names) && names[i] != "" {
			name = names[i]
		}
		cells := []string{name}
		for _, k := range factsShown {
			cells = append(cells, orDash(f[k]))
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	return b.String()
}

// deviceFacts is the device_get view of a device's facts.
type deviceFacts struct {
	Facts map[string]string `json:"facts"`
	At    string            `json:"collected_at"`
}

func (s *Server) factsOf(id string) *deviceFacts {
	if s.Facts == nil {
		return nil
	}
	e, ok := s.Facts.Entry(id)
	if !ok {
		return nil
	}
	return &deviceFacts{Facts: e.Facts, At: e.At.Format("2006-01-02 15:04 UTC")}
}
