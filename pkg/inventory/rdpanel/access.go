package rdpanel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// fetchAccess reads GET /auth/me/access: the devices the token's user may
// connect to, with the control role each connection runs under. Devices the
// panel's rules deny are not listed at all.
func (p *Provider) fetchAccess(ctx context.Context) (*inventory.Snapshot, error) {
	items, err := listAll[accessDTO](ctx, p, "/auth/me/access", nil)
	if err != nil {
		return nil, fmt.Errorf("my access: %w", err)
	}
	snap := &inventory.Snapshot{Devices: make([]inventory.Device, 0, len(items))}
	groups := map[string]int{}
	var order []string
	for _, a := range items {
		d := a.deviceDTO.device()
		d.Tags = a.Tags
		for _, b := range a.Books {
			d.Books = append(d.Books, b.Name)
		}
		d.HasPassword = a.PasswordAvailable
		acc := &inventory.Access{Cause: a.Cause, Capabilities: a.Capabilities,
			WindowRequired: a.WindowRequired, WindowUntil: p.localTime(a.WindowUntil)}
		if a.Rule != nil {
			acc.Rule = *a.Rule
		}
		if a.Role != nil {
			acc.Role = *a.Role
		}
		if acc.Capabilities == nil {
			acc.Capabilities = map[string]bool{}
		}
		d.Access = acc
		snap.Devices = append(snap.Devices, d)
		if d.Group != "" {
			if _, ok := groups[d.Group]; !ok {
				order = append(order, d.Group)
			}
			groups[d.Group]++
		}
	}
	for _, g := range order {
		snap.Groups = append(snap.Groups, inventory.Group{Name: g, Devices: groups[g], Source: Name})
	}
	return snap, nil
}

type accessDTO struct {
	deviceDTO
	Cause        string          `json:"cause"`
	Rule         *string         `json:"rule"`
	Role         *string         `json:"role"`
	Capabilities map[string]bool `json:"capabilities"`
	Tags         []string        `json:"tags"`
	Books        []struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		Personal bool   `json:"personal"`
	} `json:"books"`
	PasswordAvailable bool       `json:"password_available"`
	WindowRequired    bool       `json:"window_required"`
	WindowUntil       *time.Time `json:"window_until"`
}

// ClientToken is a short-lived RustDesk client token of the agent's panel
// account: hbbs accepts it for MUST_LOGIN and checks the connection rules
// against the account; the client API (/api/ab/*) serves the account's
// address books, passwords included, with it.
type ClientToken struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
	Username    string    `json:"username"`
}

// String hides the token, so a ClientToken printed by mistake leaks nothing.
func (t ClientToken) String() string {
	return fmt.Sprintf("client token of %s until %s", t.Username, t.ExpiresAt.Format(time.RFC3339))
}

// refreshBefore renews a client token this long before it expires.
const refreshBefore = 5 * time.Minute

// ClientToken returns a valid client token, minting a new one (POST
// /auth/client-token) when there is none or it expires within five minutes.
// The API token needs scope connect or write.
func (p *Provider) ClientToken(ctx context.Context) (ClientToken, error) {
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	if t := p.clientTk; t != nil && time.Until(t.ExpiresAt) > refreshBefore {
		return *t, nil
	}
	t, err := p.mintClientToken(ctx, time.Hour)
	if err != nil {
		return ClientToken{}, err
	}
	p.clientTk = &t
	return t, nil
}

func (p *Provider) mintClientToken(ctx context.Context, ttl time.Duration) (ClientToken, error) {
	body, _ := json.Marshal(map[string]int{"expires_in": int(ttl.Seconds())})
	u := *p.base
	u.Path += "/auth/client-token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return ClientToken{}, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return ClientToken{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		se := &StatusError{Status: resp.StatusCode}
		var eb struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&eb) == nil {
			se.Code, se.Message = eb.Error.Code, eb.Error.Message
		}
		if resp.StatusCode == http.StatusForbidden {
			return ClientToken{}, fmt.Errorf("the API token cannot mint client tokens (it needs scope connect or write): %w", se)
		}
		return ClientToken{}, se
	}
	var t ClientToken
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&t); err != nil {
		return ClientToken{}, fmt.Errorf("decode client token: %w", err)
	}
	if t.AccessToken == "" || t.ExpiresAt.IsZero() {
		return ClientToken{}, fmt.Errorf("the panel answered without a client token")
	}
	return t, nil
}

// Origin is the panel's address without the admin API path: the client API
// (/api/ab/*, /api/login) lives there.
func (p *Provider) Origin() string {
	u := *p.base
	u.Path = strings.TrimSuffix(u.Path, "/api/v1/admin")
	u.RawQuery = ""
	return u.String()
}

// ClientTokenString is ClientToken's bare token, for connect.TokenSource.
func (p *Provider) ClientTokenString(ctx context.Context) (string, error) {
	t, err := p.ClientToken(ctx)
	return t.AccessToken, err
}
