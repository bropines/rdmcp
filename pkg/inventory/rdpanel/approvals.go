package rdpanel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Approval is a request for a human's approval kept by the panel
// (/api/v1/admin/approvals). The agent asks; an admin decides in the
// panel's UI; the agent consumes the approval once, for the same arguments
// and devices.
type Approval struct {
	ID            string    `json:"id"`
	Status        string    `json:"status"` // pending, approved, denied, consumed, expired
	Summary       string    `json:"summary"`
	Level         string    `json:"level"`
	Targets       []string  `json:"targets"`
	TargetsSHA256 string    `json:"targets_sha256"`
	ArgsSHA256    string    `json:"args_sha256"`
	Why           []string  `json:"why"`
	Requester     *Ref      `json:"requester"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	DecidedBy     *Ref      `json:"decided_by"`
	Reason        string    `json:"reason"`
	URL           string    `json:"url"`
	// WindowUntil: the access window the consume opened on the targets.
	WindowUntil *time.Time `json:"window_until"`
}

// DecidedByName is who decided, "" when nobody has.
func (a *Approval) DecidedByName() string {
	if a.DecidedBy == nil {
		return ""
	}
	return a.DecidedBy.Name
}

// SelfDecided reports whether the requester decided its own request (the
// panel refuses that; checked here too).
func (a *Approval) SelfDecided() bool {
	return a.DecidedBy != nil && a.Requester != nil && a.DecidedBy.ID == a.Requester.ID
}

// ApprovalRequest is what POST /approvals takes.
type ApprovalRequest struct {
	Summary       string   `json:"summary"`
	Level         string   `json:"level"`
	Targets       []string `json:"targets"`
	TargetsSHA256 string   `json:"targets_sha256"`
	ArgsSHA256    string   `json:"args_sha256"`
	Why           []string `json:"why,omitempty"`
	TTLSeconds    int      `json:"ttl_seconds,omitempty"`
	Actor         string   `json:"actor,omitempty"`
	// WindowSeconds: how long the access window the consume opens lasts
	// (60..3600; 0: the panel default, 15 minutes).
	WindowSeconds int `json:"window_seconds,omitempty"`
}

// Limits of POST /approvals.
const (
	MaxApprovalTargets = 1000
	maxSummary         = 2000
	maxWhy             = 20
	maxWhyLen          = 500
)

// TargetsSHA256 is the panel's canonical hash of a device set:
// sha256(join(sort(uniq(ids)), "\n")).
func TargetsSHA256(ids []string) string {
	s := slices.Clone(ids)
	slices.Sort(s)
	s = slices.Compact(s)
	sum := sha256.Sum256([]byte(strings.Join(s, "\n")))
	return hex.EncodeToString(sum[:])
}

// The panel's refusals of a consume, by error code.
const (
	CodeApprovalPending  = "approval_pending"
	CodeApprovalDenied   = "approval_denied"
	CodeApprovalExpired  = "approval_expired"
	CodeApprovalConsumed = "approval_consumed"
	CodeApprovalMismatch = "approval_mismatch"
	CodeApprovalLimit    = "approval_limit"
)

// IsCode reports whether err is a panel error with this code.
func IsCode(err error, code string) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == code
}

// CreateApproval asks for an approval (POST /approvals).
func (p *Provider) CreateApproval(ctx context.Context, r ApprovalRequest) (*Approval, error) {
	if len(r.Targets) == 0 || len(r.Targets) > MaxApprovalTargets {
		return nil, fmt.Errorf("an approval covers 1 to %d devices, not %d", MaxApprovalTargets, len(r.Targets))
	}
	r.TargetsSHA256 = TargetsSHA256(r.Targets)
	r.Summary = clip(r.Summary, maxSummary)
	if len(r.Why) > maxWhy {
		r.Why = r.Why[:maxWhy]
	}
	for i := range r.Why {
		r.Why[i] = clip(r.Why[i], maxWhyLen)
	}
	r.Actor = clip(r.Actor, 128)
	var a Approval
	if err := p.post(ctx, "/approvals", r, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// GetApproval reads an approval (GET /approvals/{id}).
func (p *Provider) GetApproval(ctx context.Context, id string) (*Approval, error) {
	var a Approval
	if err := p.get(ctx, "/approvals/"+pathID(id), nil, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// ConsumeApproval uses an approved request, once (POST
// /approvals/{id}/consume). The panel answers 409 with a code while it is
// pending, denied, expired or used, and 422 approval_mismatch when the
// hashes differ (the approval stays usable for what it was given for).
func (p *Provider) ConsumeApproval(ctx context.Context, id, argsSHA256, targetsSHA256 string) (*Approval, error) {
	var a Approval
	if err := p.post(ctx, "/approvals/"+pathID(id)+"/consume",
		map[string]string{"args_sha256": argsSHA256, "targets_sha256": targetsSHA256}, &a); err != nil {
		return nil, err
	}
	if a.Status != "consumed" {
		return nil, fmt.Errorf("the panel consumed approval %s but reports status %q", id, a.Status)
	}
	return &a, nil
}

// PostAudit hands journal records to the panel (POST /audit/external).
// Each record needs event_id, time and tool; a repeated event_id is
// ignored, so sending again after a failure is safe.
func (p *Provider) PostAudit(ctx context.Context, records []json.RawMessage) (accepted, duplicates int, err error) {
	var r struct {
		Accepted   int `json:"accepted"`
		Duplicates int `json:"duplicates"`
	}
	if err := p.post(ctx, "/audit/external", map[string]any{"records": records}, &r); err != nil {
		return 0, 0, err
	}
	return r.Accepted, r.Duplicates, nil
}

func (p *Provider) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	u := *p.base
	u.Path += path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		se := &StatusError{Status: resp.StatusCode}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			se.RetryAfter = time.Duration(s) * time.Second
		}
		var eb struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&eb) == nil {
			se.Code, se.Message = eb.Error.Code, eb.Error.Message
		}
		return se
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// pathID keeps an ID to one path segment.
func pathID(id string) string {
	return strings.NewReplacer("/", "", "?", "", "#", "", "..", "").Replace(id)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
