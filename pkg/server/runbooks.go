package server

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/runbook"
)

type runbookListIn struct{}

type runbookInfo struct {
	*runbook.Runbook
	OS []string `json:"os"`
}

type runbookListOut struct {
	Runbooks []runbookInfo `json:"runbooks"`
}

func (s *Server) toolRunbookList(ctx context.Context, req *mcp.CallToolRequest, _ runbookListIn) (*mcp.CallToolResult, runbookListOut, error) {
	var out runbookListOut
	var b strings.Builder
	for _, n := range s.Runbooks.Names() {
		r := s.Runbooks[n]
		out.Runbooks = append(out.Runbooks, runbookInfo{r, r.OS()})
		var flags []string
		if r.ReadOnly {
			flags = append(flags, "read-only")
		}
		if r.Dangerous {
			flags = append(flags, "dangerous: always approved by a human")
		} else if r.Approve {
			flags = append(flags, "approved by a human")
		}
		fmt.Fprintf(&b, "%s — %s [%s]", r.Name, r.Description, strings.Join(r.OS(), ", "))
		if len(flags) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(flags, "; "))
		}
		b.WriteString("\n")
		for _, p := range r.Params {
			fmt.Fprintf(&b, "    %s: %s", p.Name, p.Type)
			if len(p.Values) > 0 {
				fmt.Fprintf(&b, " (%s)", strings.Join(p.Values, "|"))
			}
			if p.Required {
				b.WriteString(", required")
			}
			if p.Default != "" {
				fmt.Fprintf(&b, ", default %s", p.Default)
			}
			if p.Description != "" {
				fmt.Fprintf(&b, " — %s", p.Description)
			}
			b.WriteString("\n")
		}
	}
	if len(out.Runbooks) == 0 {
		b.WriteString("no runbooks")
	}
	return text(b.String()), out, nil
}

type runbookRunIn struct {
	Name     string         `json:"name" jsonschema:"runbook name from runbook_list"`
	Params   map[string]any `json:"params,omitempty" jsonschema:"the runbook's parameters"`
	Snapshot string         `json:"snapshot_id,omitempty" jsonschema:"snapshot from targets_resolve; required for more than one device"`
	Device   string         `json:"device,omitempty" jsonschema:"one device (ID, alias or hostname) instead of a snapshot"`
	Parallel int            `json:"parallel,omitempty" jsonschema:"devices at a time"`
	Canary   int            `json:"canary,omitempty" jsonschema:"run on this many devices first and on the rest only if all of them succeeded"`
	StopPct  int            `json:"stop_on_fail_pct,omitempty" jsonschema:"start no more devices once more than this percentage failed"`
	Wait     *int           `json:"wait_seconds,omitempty" jsonschema:"wait this long for results before returning the job id (default 30, max 60)"`
	Force    bool           `json:"force,omitempty" jsonschema:"run even where polite mode would skip a device a person is using; needs a human approval"`
}

func (s *Server) toolRunbookRun(ctx context.Context, req *mcp.CallToolRequest, in runbookRunIn) (*mcp.CallToolResult, execOut, error) {
	r := s.Runbooks[in.Name]
	if r == nil {
		return nil, execOut{}, fmt.Errorf("no runbook %q; runbook_list shows them", in.Name)
	}
	vals, err := r.Bind(in.Params)
	if err != nil {
		return nil, execOut{}, err
	}
	t, err := s.actionTargets(ctx, in.Snapshot, in.Device)
	if err != nil {
		return nil, execOut{}, err
	}
	var why []string
	switch {
	case r.Dangerous:
		why = append(why, "runbook "+r.Name+" is marked dangerous")
	case r.Approve:
		why = append(why, "runbook "+r.Name+" asks for an approval")
	}
	return s.runAction(ctx, req, action{
		tool: "runbook_run", level: policy.Runbook, runbook: r.Name,
		summary: "runbook " + r.Name + paramNote(vals), targets: t,
		command: func(d *inventory.Device) (string, string) {
			c, ok := r.Command(d.OSFamily, vals)
			if !ok {
				return "", "runbook " + r.Name + " has no script for " + orDash(d.OSFamily)
			}
			return c, ""
		},
		opts: connect.ExecOptions{Timeout: r.TimeoutOr(s.Limits.timeout(0)), Parallel: in.Parallel,
			Canary: in.Canary, StopOnFail: float64(in.StopPct)},
		wait: in.Wait, force: in.Force, noPolite: r.ReadOnly, changes: !r.ReadOnly, why: why,
	})
}

func paramNote(vals map[string]string) string {
	if len(vals) == 0 {
		return ""
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(vals)) {
		if vals[k] != "" {
			parts = append(parts, k+"="+vals[k])
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}
