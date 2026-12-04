package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
)

// WatchCheck is one rule of the watch: the devices a selector matches are
// the ones that need a look.
type WatchCheck struct {
	Name     string `yaml:"name" json:"name"`
	Selector string `yaml:"selector" json:"selector"`
}

// DefaultWatchChecks are used when the config lists none.
var DefaultWatchChecks = []WatchCheck{
	{"disk almost full (<10% free)", "fact:disk_free_pct<10"},
	{"memory almost full (<5% free)", "fact:mem_free_pct<5"},
	{"a reboot is pending", "fact:pending_reboot=true"},
	{"not restarted for 14 days", "fact:uptime_hours>336"},
	{"offline for more than 3 days", "seen:>3d"},
	{"RustDesk older than 1.3", "version:<1.3"},
}

// Watch says what a watch run looks at and where its report goes.
type Watch struct {
	Targets string       // selector, default "all"
	Checks  []WatchCheck // default DefaultWatchChecks
	Dir     string       // where latest.json and latest.md are written
	Webhook string       // optional: POST the report as JSON when a check matched
	HTTP    *http.Client
}

// WatchHit is one check's result.
type WatchHit struct {
	Name     string   `json:"name"`
	Selector string   `json:"selector"`
	Devices  []string `json:"devices"`
	Error    string   `json:"error,omitempty"`
}

// WatchReport is the result of a watch run.
type WatchReport struct {
	At        time.Time  `json:"at"`
	Targets   string     `json:"targets"`
	Devices   int        `json:"devices"`
	Probed    int        `json:"probed"`
	Unreached []string   `json:"unreached,omitempty"` // "name: status"
	Hits      []WatchHit `json:"checks"`
}

// Matched is the number of checks that found devices.
func (r *WatchReport) Matched() int {
	n := 0
	for _, h := range r.Hits {
		if len(h.Devices) > 0 {
			n++
		}
	}
	return n
}

// RunWatch collects facts on the online targets the policy lets the facts
// probe run on, then evaluates the checks. It only reads.
func (s *Server) RunWatch(ctx context.Context, w Watch) (*WatchReport, error) {
	if s.Exec == nil || s.Facts == nil {
		return nil, errors.New("watch needs a RustDesk server profile and a facts store")
	}
	if w.Targets == "" {
		w.Targets = "all"
	}
	if len(w.Checks) == 0 {
		w.Checks = DefaultWatchChecks
	}
	v, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	sel, err := s.Resolver.Select(v, w.Targets)
	if err != nil {
		return nil, err
	}
	rep := &WatchReport{At: s.now(), Targets: sel.Selector, Devices: len(sel.Devices)}
	inTargets := map[string]bool{}
	var probe []inventory.Device
	var cmds []string
	for _, d := range sel.Devices {
		inTargets[d.ID] = true
		c, ok := facts.Command(d.OSFamily)
		if !ok || d.Presence.Known && !d.Presence.Online {
			continue
		}

		probe, cmds = append(probe, d), append(cmds, c)
	}
	if len(probe) > 0 {
		dec, err := s.Policy.Decide(policy.Request{Level: policy.Runbook, Runbook: FactsRunbook, Devices: probe})
		if err != nil {
			return nil, err
		}
		allowed := map[string]bool{}
		for _, id := range dec.Allowed {
			allowed[id] = true
		}
		var pd []inventory.Device
		var pc []string
		for i, d := range probe {
			switch {
			case !allowed[d.ID]:
			case d.NeedsWindow(s.now()):
				// Nobody is there to approve a window for a scheduled run.
				rep.Unreached = append(rep.Unreached, d.Name()+": "+connect.StatusNoWindow)
			default:
				pd, pc = append(pd, d), append(pc, cmds[i])
			}
		}
		start := s.now()
		items := s.storeFacts(s.Exec.Exec(ctx, pd, pc, connect.ExecOptions{Timeout: s.Limits.timeout(0), Parallel: s.Limits.Parallel}, nil))
		rec := audit.Record{Actor: "rdmcp watch", Tool: "watch", Level: string(policy.Runbook), Reason: "facts",
			DurationMS: s.now().Sub(start).Milliseconds()}
		for _, it := range items {
			rec.Targets = append(rec.Targets, it.ID)
			rec.Results = append(rec.Results, audit.DeviceResult{Device: it.ID, Status: it.Status, DurationMS: it.Duration.Milliseconds()})
			if it.Status == "ok" {
				rep.Probed++
			} else {
				rep.Unreached = append(rep.Unreached, it.Name+": "+it.Status)
			}
		}
		if err := s.journal(ctx, nil, rec); err != nil {
			return nil, err
		}
	}
	// Facts just changed: select again on a fresh view.
	v, err = s.view(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range w.Checks {
		h := WatchHit{Name: c.Name, Selector: c.Selector, Devices: []string{}}
		got, err := s.Resolver.Select(v, c.Selector)
		if err != nil {
			h.Error = err.Error()
		} else {
			for _, d := range got.Devices {
				if inTargets[d.ID] {
					h.Devices = append(h.Devices, d.Name())
				}
			}
			slices.Sort(h.Devices)
		}
		rep.Hits = append(rep.Hits, h)
	}
	if w.Dir != "" {
		if err := writeWatch(w.Dir, rep); err != nil {
			return rep, err
		}
	}
	if w.Webhook != "" && rep.Matched() > 0 {
		if err := postWatch(ctx, w, rep); err != nil {
			return rep, fmt.Errorf("webhook: %w", err)
		}
	}
	return rep, nil
}

// Markdown renders the report.
func (r *WatchReport) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet watch, %s\n\n%d devices in %q, facts from %d.\n\n", r.At.Format("2006-01-02 15:04"), r.Devices, r.Targets, r.Probed)
	for _, h := range r.Hits {
		switch {
		case h.Error != "":
			fmt.Fprintf(&b, "- **%s**: check failed: %s\n", h.Name, h.Error)
		case len(h.Devices) == 0:
			fmt.Fprintf(&b, "- %s: none\n", h.Name)
		default:
			shown := h.Devices
			more := ""
			if len(shown) > 30 {
				shown, more = shown[:30], fmt.Sprintf(" … and %d more", len(h.Devices)-30)
			}
			fmt.Fprintf(&b, "- **%s** (%d, `%s`): %s%s\n", h.Name, len(h.Devices), h.Selector, strings.Join(shown, ", "), more)
		}
	}
	if len(r.Unreached) > 0 {
		fmt.Fprintf(&b, "\nNot reached (%d): %s\n", len(r.Unreached), strings.Join(r.Unreached, ", "))
	}
	return b.String()
}

func writeWatch(dir string, r *WatchReport) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	j, _ := json.MarshalIndent(r, "", " ")
	for name, data := range map[string][]byte{"latest.json": j, "latest.md": []byte(r.Markdown())} {
		tmp := filepath.Join(dir, name+".tmp")
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func postWatch(ctx context.Context, w Watch, r *WatchReport) error {
	body, _ := json.Marshal(map[string]any{"event": "rdmcp.watch", "text": r.Markdown(), "report": r})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.Webhook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := w.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

type watchReportIn struct{}

func (s *Server) toolWatchReport(ctx context.Context, req *mcp.CallToolRequest, _ watchReportIn) (*mcp.CallToolResult, *WatchReport, error) {
	if s.WatchDir == "" {
		return nil, nil, errors.New("no watch folder configured")
	}
	b, err := os.ReadFile(filepath.Join(s.WatchDir, "latest.json"))
	if errors.Is(err, os.ErrNotExist) {
		return text("no watch report yet: the operator runs `rdmcp watch` (once or as a schedule)"), nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var r WatchReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, nil, err
	}
	age := s.now().Sub(r.At).Round(time.Minute)
	return text(r.Markdown() + fmt.Sprintf("\n(report is %s old; facts_collect refreshes facts on demand)", age)), &r, nil
}
