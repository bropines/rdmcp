package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/policy"
)

// actionSet is the devices an action call works on.
type actionSet struct {
	snapshot, selector string
	devices            []inventory.Device
	denied             []policy.Denial // gone from the inventory since the snapshot
}

// actionTargets resolves a snapshot, or one named device. Several devices
// need a snapshot so the agent previewed exactly what it acts on.
func (s *Server) actionTargets(ctx context.Context, snapshot, device string) (*actionSet, error) {
	v, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case snapshot != "" && device != "":
		return nil, errors.New("give snapshot_id or device, not both")
	case device != "":
		d, err := findDevice(v, device)
		if err != nil {
			return nil, err
		}
		return &actionSet{selector: "id:" + d.ID, devices: []inventory.Device{d}}, nil
	case snapshot == "":
		return nil, errors.New("give snapshot_id (from targets_resolve) or device")
	}
	snap, err := s.Snapshots.Get(snapshot)
	if err != nil {
		return nil, err
	}
	a := &actionSet{snapshot: snap.ID, selector: snap.Selector}
	for _, id := range snap.IDs {
		if d, ok := v.Device(id); ok {
			a.devices = append(a.devices, d)
		} else {
			a.denied = append(a.denied, policy.Denial{Device: id, Reason: "no longer in the inventory"})
		}
	}
	return a, nil
}

// gate is one action to authorize.
type gate struct {
	level    policy.Level
	runbook  string
	devices  []inventory.Device
	summary  string // what will be done, for the human ("exec: ipconfig")
	snapshot string
	denied   []policy.Denial // already refused before the policy
	why      []string        // more reasons a human must approve
}

// granted is what authorize allowed.
type granted struct {
	allowed    []string
	denied     []policy.Denial
	approvedBy string
	why        []string
}

func (g *granted) reason() string { return strings.Join(g.why, "; ") }

// ErrApprovalUnavailable: an approval is needed and nobody can be asked.
var ErrApprovalUnavailable = errors.New("approval unavailable")

// authorize runs the policy and, when it asks for one, a human approval.
// Refusals are journaled here; the caller journals the run.
func (s *Server) authorize(ctx context.Context, req *mcp.CallToolRequest, g gate) (*granted, *mcp.CallToolResult, error) {
	refuse := func(dec audit.Decision, reason string, denied []policy.Denial) error {
		ids := make([]string, 0, len(g.devices))
		for _, d := range g.devices {
			ids = append(ids, d.ID)
		}
		if err := s.journal(ctx, req, audit.Record{Targets: ids, Snapshot: g.snapshot, Level: string(g.level),
			Decision: dec, Reason: reason}); err != nil {
			return err
		}
		var b strings.Builder
		b.WriteString("refused: " + reason)
		if len(denied) > 0 {
			b.WriteString("\n")
			writeDenied(&b, denied)
		}
		return errors.New(strings.TrimSpace(b.String()))
	}
	if len(g.devices) == 0 {
		return nil, nil, refuse(audit.Deny, "no device left to act on", g.denied)
	}
	dec, err := s.Policy.Decide(policy.Request{Level: g.level, Runbook: g.runbook, Devices: g.devices})
	if err != nil {
		return nil, nil, err
	}
	if len(g.why) > 0 && len(dec.Allowed) > 0 {
		dec.Why, dec.NeedApproval = append(dec.Why, g.why...), true
	}
	out := &granted{allowed: dec.Allowed, denied: append(append([]policy.Denial{}, g.denied...), dec.Denied...), why: dec.Why}
	if len(dec.Allowed) == 0 {
		return nil, nil, refuse(audit.Deny, fmt.Sprintf("the policy allows %s on none of the %d devices", g.level, len(g.devices)), out.denied)
	}
	// RD Panel access windows: hbbs lets the account in only while one is
	// open, for reads too. Consuming a panel approval opens it.
	window := 0
	now := s.now()
	for _, d := range g.devices {
		if slices.Contains(dec.Allowed, d.ID) && d.NeedsWindow(now) {
			window++
		}
	}
	if window > 0 {
		dec.NeedApproval = true
		dec.Why = append(dec.Why, fmt.Sprintf("RD Panel lets the agent connect to %d device(s) only inside an approved access window, and none is open", window))
		out.why = dec.Why
	}
	if !dec.NeedApproval {
		return out, nil, nil
	}
	names := make([]string, 0, len(dec.Allowed))
	byID := map[string]string{}
	for _, d := range g.devices {
		byID[d.ID] = d.Name()
	}
	for _, id := range dec.Allowed {
		names = append(names, byID[id])
	}
	a := approval{summary: g.summary, level: g.level, devices: names, why: dec.Why, ids: dec.Allowed,
		key: approvalKey(req, g.level, dec.Allowed), argsKey: approvalKey(req, g.level, nil), window: window > 0}
	by, ask, err := s.approve(ctx, req, a)
	switch {
	case ask != nil:
		return nil, ask, nil
	case errors.Is(err, ErrApprovalUnavailable):
		return nil, nil, refuse(audit.Approval, "a human approval is needed ("+out.reason()+
			") and this MCP client cannot ask one ("+err.Error()+"). Ask the operator to run it from a client that supports elicitation, set up approvals in RD Panel (policy.approvals), or narrow the targets.", out.denied)
	case err != nil:
		return nil, nil, refuse(audit.Deny, "not approved: "+err.Error(), out.denied)
	}
	out.approvedBy = by
	return out, nil, nil
}

// approval is what a human is asked to confirm.
type approval struct {
	summary string
	level   policy.Level
	devices []string
	why     []string
	key     string   // binds an answer to this exact call and device set
	ids     []string // device IDs
	argsKey string   // the call without its devices (the panel checks those apart)
	window  bool     // an access window is needed: only the panel can open one
}

// message is the text a human approves. RD Panel parses its format for
// display (TestApprovalSummaryFormat): tell the panel before changing it.
func (a approval) message() string {
	var b strings.Builder
	fmt.Fprintf(&b, "An AI agent asks to run on %d device(s), access level %s:\n\n  %s\n\n", len(a.devices), a.level, a.summary)
	shown := a.devices
	if len(shown) > 15 {
		shown = shown[:15]
	}
	b.WriteString("Devices: " + strings.Join(shown, ", "))
	if len(a.devices) > len(shown) {
		fmt.Fprintf(&b, " and %d more", len(a.devices)-len(shown))
	}
	if len(a.why) > 0 {
		b.WriteString("\nApproval needed because: " + strings.Join(a.why, "; "))
	}
	return b.String()
}

// approvalKey hashes the tool, its arguments, the level and the devices.
func approvalKey(req *mcp.CallToolRequest, level policy.Level, ids []string) string {
	h := sha256.New()
	if req != nil {
		h.Write([]byte(req.Params.Name))
		h.Write([]byte{0})
		var args map[string]any
		if json.Unmarshal(req.Params.Arguments, &args) == nil {
			b, _ := json.Marshal(args) // map keys sorted: a stable form
			h.Write(b)
		}
	}
	h.Write([]byte{0})
	h.Write([]byte(level))
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	for _, id := range sorted {
		h.Write([]byte{0})
		h.Write([]byte(id))
	}
	return hex.EncodeToString(h.Sum(nil))
}

const approveInput = "approve"

// pendingApproval is an approval asked for and not answered yet.
type pendingApproval struct {
	key     string
	expires time.Time
}

// approve asks a human. With an Approver it asks synchronously. Otherwise
// it asks through MCP elicitation, which the client shows to its user (the
// agent cannot answer it): the first call returns an input-required result
// with a one-time request state; the client asks the user and calls again
// with the answer and that state. The state is accepted once, only for the
// same arguments and devices, and for 10 minutes.
func (s *Server) approve(ctx context.Context, req *mcp.CallToolRequest, a approval) (string, *mcp.CallToolResult, error) {
	if a.window {
		if s.PanelApprovals == nil {
			return "", nil, fmt.Errorf("%w: RD Panel requires an access window and only an approval in the panel opens one (set inventory.rdpanel and policy.approvals)", ErrApprovalUnavailable)
		}
		return s.approvePanel(ctx, req, a)
	}
	if s.Approver != nil {
		by, err := s.Approver(ctx, a.message())
		return by, nil, err
	}
	if s.usePanel(req) {
		return s.approvePanel(ctx, req, a)
	}
	if req == nil || req.Session == nil {
		return "", nil, fmt.Errorf("%w: no client session", ErrApprovalUnavailable)
	}
	ip := req.Session.InitializeParams()
	if ip == nil || ip.Capabilities == nil || ip.Capabilities.Elicitation == nil {
		return "", nil, fmt.Errorf("%w: the client does not support elicitation", ErrApprovalUnavailable)
	}

	if state := req.Params.RequestState; state != "" {
		s.approvalMu.Lock()
		p, ok := s.approvals[state]
		delete(s.approvals, state)
		s.approvalMu.Unlock()
		switch {
		case !ok || s.now().After(p.expires):
			return "", nil, errors.New("the approval request is unknown or expired; call again to ask anew")
		case p.key != a.key:
			return "", nil, errors.New("the approval was given for other arguments or devices")
		}
		res, _ := req.Params.InputResponses[approveInput].(*mcp.ElicitResult)
		switch {
		case res == nil:
			return "", nil, errors.New("no answer from the user")
		case res.Action != "accept":
			return "", nil, fmt.Errorf("the user chose %s", res.Action)
		}
		if ok, _ := res.Content[approveInput].(bool); !ok {
			return "", nil, errors.New("the user did not tick approve")
		}
		return "elicitation:" + actor(req), nil, nil
	}

	state := rand.Text()
	s.approvalMu.Lock()
	if s.approvals == nil {
		s.approvals = map[string]pendingApproval{}
	}
	now := s.now()
	for k, p := range s.approvals {
		if now.After(p.expires) {
			delete(s.approvals, k)
		}
	}
	s.approvals[state] = pendingApproval{key: a.key, expires: now.Add(10 * time.Minute)}
	s.approvalMu.Unlock()
	return "", &mcp.CallToolResult{RequestState: state, InputRequests: mcp.InputRequestMap{
		approveInput: &mcp.ElicitParams{
			Mode:    "form",
			Message: a.message(),
			RequestedSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					approveInput: map[string]any{"type": "boolean", "title": "Approve this action",
						"description": "Tick to let it run on the devices listed"},
				},
				"required": []string{approveInput},
			},
		},
	}}, nil
}

// actor names the MCP client of a call.
func actor(req *mcp.CallToolRequest) string {
	if req == nil || req.Session == nil {
		return ""
	}
	if req.Extra != nil && req.Extra.TokenInfo != nil && req.Extra.TokenInfo.UserID != "" {
		name := "token:" + req.Extra.TokenInfo.UserID
		if ip := req.Session.InitializeParams(); ip != nil && ip.ClientInfo != nil {
			name += " (" + ip.ClientInfo.Name + ")"
		}
		return name
	}
	if ip := req.Session.InitializeParams(); ip != nil && ip.ClientInfo != nil {
		return ip.ClientInfo.Name
	}
	return ""
}
