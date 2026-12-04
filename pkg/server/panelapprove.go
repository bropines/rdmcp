package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/inventory/rdpanel"
)

// PanelApprovals asks RD Panel for approvals (rdpanel.Provider in the
// binary): an admin decides in the panel, never the agent's account.
type PanelApprovals interface {
	CreateApproval(ctx context.Context, r rdpanel.ApprovalRequest) (*rdpanel.Approval, error)
	GetApproval(ctx context.Context, id string) (*rdpanel.Approval, error)
	ConsumeApproval(ctx context.Context, id, argsSHA256, targetsSHA256 string) (*rdpanel.Approval, error)
}

// Approval channels (Server.ApprovalMode).
const (
	ApproveAuto        = "auto"        // elicitation when the client has it, else the panel
	ApproveElicitation = "elicitation" // only the MCP client
	ApprovePanel       = "panel"       // only RD Panel
)

const panelApprovalTTL = 10 * time.Minute

var (
	// panelWait is how long a repeated call waits for a pending approval
	// before answering "still waiting".
	panelWait = 25 * time.Second
	panelPoll = 2 * time.Second
)

// panelPending is an approval asked in the panel, by the call's arguments.
type panelPending struct {
	id, url string
	expires time.Time
}

// usePanel says whether this call's approval goes through the panel.
func (s *Server) usePanel(req *mcp.CallToolRequest) bool {
	if s.PanelApprovals == nil {
		return false
	}
	switch s.ApprovalMode {
	case ApprovePanel:
		return true
	case ApproveElicitation:
		return false
	}
	if req == nil || req.Session == nil {
		return true
	}
	ip := req.Session.InitializeParams()
	return ip == nil || ip.Capabilities == nil || ip.Capabilities.Elicitation == nil
}

// approvePanel asks RD Panel. The first call creates the request and
// answers with its link; the agent tells the user and calls again with the
// same arguments. A repeated call waits a little for the decision, then
// consumes the approval: once, for the same arguments and devices.
func (s *Server) approvePanel(ctx context.Context, req *mcp.CallToolRequest, a approval) (string, *mcp.CallToolResult, error) {
	targets := rdpanel.TargetsSHA256(a.ids)
	s.approvalMu.Lock()
	p, ok := s.panelApprovals[a.argsKey]
	s.approvalMu.Unlock()
	forget := func() {
		s.approvalMu.Lock()
		delete(s.panelApprovals, a.argsKey)
		s.approvalMu.Unlock()
	}
	if !ok || s.now().After(p.expires) {
		return s.askPanel(ctx, req, a)
	}

	// Wait for the decision a little; most come within seconds.
	deadline := time.Now().Add(panelWait)
	for {
		got, err := s.PanelApprovals.GetApproval(ctx, p.id)
		if err != nil {
			if isNotFound(err) {
				forget()
				return "", nil, errors.New("the panel no longer knows the approval request; call again to ask anew")
			}
			return "", nil, fmt.Errorf("panel approval %s: %w", p.id, err)
		}
		if got.Status != "pending" || time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return "", nil, ctx.Err()
		case <-time.After(panelPoll):
		}
	}

	got, err := s.PanelApprovals.ConsumeApproval(ctx, p.id, a.argsKey, targets)
	switch {
	case err == nil:
		forget()
		if got.SelfDecided() {
			return "", nil, fmt.Errorf("approval %s was decided by the account that asked for it; refused", p.id)
		}
		who := got.DecidedByName()
		if who == "" {
			return "", nil, fmt.Errorf("approval %s carries no approver; refused", p.id)
		}
		return "panel:" + who, nil, nil
	case rdpanel.IsCode(err, rdpanel.CodeApprovalPending):
		return "", waiting(p, false), nil
	case rdpanel.IsCode(err, rdpanel.CodeApprovalMismatch):
		// The approval stays good for what it was given for.
		return "", nil, fmt.Errorf("approval %s was given for another device set or other arguments (the devices changed since it was asked for); run it on the same devices, or ask anew with a new snapshot", p.id)
	case rdpanel.IsCode(err, rdpanel.CodeApprovalDenied):
		forget()
		reason := ""
		if a, gerr := s.PanelApprovals.GetApproval(ctx, p.id); gerr == nil {
			reason = a.DecidedByName()
			if a.Reason != "" {
				reason += ": " + a.Reason
			}
		}
		return "", nil, fmt.Errorf("denied in the panel (%s)", reason)
	case rdpanel.IsCode(err, rdpanel.CodeApprovalExpired):
		forget()
		return "", nil, errors.New("the approval request expired before anyone approved it; call again to ask anew")
	case rdpanel.IsCode(err, rdpanel.CodeApprovalConsumed):
		forget()
		return "", nil, errors.New("that approval was already used; call again to ask anew")
	case isNotFound(err):
		forget()
		return "", nil, errors.New("the panel no longer knows the approval request; call again to ask anew")
	}
	return "", nil, fmt.Errorf("panel approval %s: %w", p.id, err)
}

func (s *Server) askPanel(ctx context.Context, req *mcp.CallToolRequest, a approval) (string, *mcp.CallToolResult, error) {
	if len(a.ids) > rdpanel.MaxApprovalTargets {
		return "", nil, fmt.Errorf("%w: the panel approves at most %d devices at once; split the snapshot", ErrApprovalUnavailable, rdpanel.MaxApprovalTargets)
	}
	got, err := s.PanelApprovals.CreateApproval(ctx, rdpanel.ApprovalRequest{
		Summary: a.message(), Level: string(a.level), Targets: a.ids, TargetsSHA256: targetsOf(a), ArgsSHA256: a.argsKey,
		Why: a.why, TTLSeconds: int(panelApprovalTTL.Seconds()), Actor: actor(req),
	})
	if err != nil {
		if rdpanel.IsCode(err, rdpanel.CodeApprovalLimit) {
			return "", nil, errors.New("too many approval requests are waiting in the panel; wait for them to be decided")
		}
		return "", nil, fmt.Errorf("ask the panel for approval: %w", err)
	}
	p := panelPending{id: got.ID, url: got.URL, expires: got.ExpiresAt}
	if p.expires.IsZero() {
		p.expires = s.now().Add(panelApprovalTTL)
	}
	s.approvalMu.Lock()
	if s.panelApprovals == nil {
		s.panelApprovals = map[string]panelPending{}
	}
	now := s.now()
	for k, q := range s.panelApprovals {
		if now.After(q.expires) {
			delete(s.panelApprovals, k)
		}
	}
	s.panelApprovals[a.argsKey] = p
	s.approvalMu.Unlock()
	if err := s.journal(ctx, req, audit.Record{Targets: a.ids, Level: string(a.level), Decision: audit.Approval,
		Reason: "asked in RD Panel: " + got.ID}); err != nil {
		return "", nil, err
	}
	return "", waiting(p, true), nil
}

// waiting is the answer while a human has not decided.
func waiting(p panelPending, first bool) *mcp.CallToolResult {
	link := p.url
	if link == "" {
		link = "the Approvals page of RD Panel"
	}
	head := "Still waiting for a human to approve this in RD Panel"
	if first {
		head = "A human must approve this in RD Panel"
	}
	return text(fmt.Sprintf("%s: %s (request %s, expires %s).\nNothing has run. Tell the user, then call this tool again with exactly the same arguments: it runs once approved, and answers like this until then.",
		head, link, p.id, p.expires.Local().Format("15:04")))
}

func isNotFound(err error) bool {
	var se *rdpanel.StatusError
	return errors.As(err, &se) && se.Status == 404
}

func targetsOf(a approval) string { return rdpanel.TargetsSHA256(a.ids) }
