// Package rdpanel reads the fleet inventory from RD Panel's admin API
// (/api/v1/admin) with a personal API token. A read-scoped token is enough:
// the provider only sends GET requests.
//
// What it reads: devices (with live presence), device groups (admins only;
// a 403 there is not an error) and the address books the token's user can
// see, for tags, aliases and whether a password is stored. Passwords
// themselves are never returned by these endpoints.
package rdpanel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// Name is the provider name in inventory.Device.Sources.
const Name = "rdpanel"

const pageSize = 500 // the admin API maximum

// maxPages bounds a paged listing (500 × 400 = 200k rows).
const maxPages = 400

// Provider reads one RD Panel.
type Provider struct {
	base   *url.URL // panel origin + /api/v1/admin
	token  string
	client *http.Client
	// SkipBooks turns off address book reads (tags, aliases) in admin mode.
	SkipBooks bool
	// Admin reads the admin inventory (/devices, /device-groups, books):
	// the token's user must be a panel admin, and the panel's connection
	// rules do not apply to admins. The default reads /auth/me/access, which
	// any user can, and reports what the rules let the agent do.
	Admin bool

	tokMu    sync.Mutex
	clientTk *ClientToken

	clockMu sync.Mutex
	skew    time.Duration // the panel's clock minus ours, from its Date header
}

// noteClock remembers how far the panel's clock is from ours. Date has
// second precision, so differences under two seconds are ignored.
func (p *Provider) noteClock(resp *http.Response) {
	t, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return
	}
	d := time.Until(t)
	if d > -2*time.Second && d < 2*time.Second {
		d = 0
	}
	p.clockMu.Lock()
	p.skew = d
	p.clockMu.Unlock()
}

// localTime turns a panel time into ours (nil stays nil).
func (p *Provider) localTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	p.clockMu.Lock()
	l := t.Add(-p.skew)
	p.clockMu.Unlock()
	return &l
}

// New returns a provider for the panel at baseURL (its origin, e.g.
// https://panel.example) using an API token (rdp_…). client may be nil.
func New(baseURL, token string, client *http.Client) (*Provider, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("rdpanel: bad panel URL (want http(s)://host)")
	}
	if token == "" {
		return nil, errors.New("rdpanel: API token is empty")
	}
	if !strings.HasSuffix(u.Path, "/api/v1/admin") {
		u.Path += "/api/v1/admin"
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Provider{base: u, token: token, client: client}, nil
}

// Name implements inventory.Provider.
func (p *Provider) Name() string { return Name }

// Me is who the token belongs to.
type Me struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	// IsService: a service account (no password, no interactive login),
	// the kind an agent should use.
	IsService bool `json:"is_service"`
	// Scope is the API token's scope: "read" or "write".
	Scope string `json:"scope"`
	// AccessWindows: every connection of the account needs an approved
	// access window (the account's flag and the panel's switch are both on).
	AccessWindows bool `json:"access_windows"`
}

// Me reports the token's user and scope (GET /auth/me).
func (p *Provider) Me(ctx context.Context) (*Me, error) {
	var r struct {
		User struct {
			Username      string `json:"username"`
			Role          string `json:"role"`
			IsService     bool   `json:"is_service"`
			AccessWindows bool   `json:"access_windows"`
		} `json:"user"`
		Scope    string `json:"api_token_scope"`
		Enforced bool   `json:"access_windows_enforced"`
	}
	if err := p.get(ctx, "/auth/me", nil, &r); err != nil {
		return nil, err
	}
	return &Me{Username: r.User.Username, Role: r.User.Role, IsService: r.User.IsService, Scope: r.Scope,
		AccessWindows: r.User.AccessWindows && r.Enforced}, nil
}

// Fetch implements inventory.Provider.
func (p *Provider) Fetch(ctx context.Context) (*inventory.Snapshot, error) {
	if !p.Admin {
		return p.fetchAccess(ctx)
	}
	devs, err := listAll[deviceDTO](ctx, p, "/devices", nil)
	if err != nil {
		return nil, fmt.Errorf("devices: %w", err)
	}
	snap := &inventory.Snapshot{Devices: make([]inventory.Device, 0, len(devs))}
	for _, d := range devs {
		snap.Devices = append(snap.Devices, d.device())
	}

	groups, err := listAll[groupDTO](ctx, p, "/device-groups", nil)
	switch {
	case err == nil:
		for _, g := range groups {
			ig := inventory.Group{Name: g.Name, Note: g.Note, Devices: g.DeviceCount, Source: Name}
			if g.Strategy != nil {
				ig.Strategy = g.Strategy.Name
			}
			snap.Groups = append(snap.Groups, ig)
		}
	case isStatus(err, http.StatusForbidden):
		// Not an admin: groups still show on each device.
	default:
		return nil, fmt.Errorf("device groups: %w", err)
	}

	if !p.SkipBooks {
		entries, err := p.bookEntries(ctx)
		if err != nil {
			return nil, fmt.Errorf("address books: %w", err)
		}
		snap.Devices = append(snap.Devices, entries...)
	}
	return snap, nil
}

// bookEntries lists the entries of every address book the user can see, as
// partial devices that Merge folds into the panel's device rows.
func (p *Provider) bookEntries(ctx context.Context) ([]inventory.Device, error) {
	books, err := listAll[bookDTO](ctx, p, "/address-books", nil)
	if err != nil {
		return nil, err
	}
	var out []inventory.Device
	for _, b := range books {
		if b.EntryCount == 0 {
			continue
		}
		path := "/address-books/" + strconv.FormatInt(b.ID, 10) + "/entries"
		entries, err := listAll[entryDTO](ctx, p, path, nil)
		if err != nil {
			return nil, fmt.Errorf("book %q: %w", b.Name, err)
		}
		for _, e := range entries {
			out = append(out, inventory.Device{
				ID: e.RustdeskID, Alias: e.Alias, Hostname: e.Hostname, OS: e.Platform,
				OSFamily: inventory.OSFamily(e.Platform), OSUser: e.OSUsername,
				Tags: e.Tags, Books: []string{b.Name},
				HasPassword: e.HasPassword || b.HasDefaultPassword,
			})
		}
	}
	return out, nil
}

// page is the admin API list envelope.
type page[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

func listAll[T any](ctx context.Context, p *Provider, path string, q url.Values) ([]T, error) {
	var all []T
	for n := 1; n <= maxPages; n++ {
		v := url.Values{}
		for k, vs := range q {
			v[k] = vs
		}
		v.Set("page", strconv.Itoa(n))
		v.Set("page_size", strconv.Itoa(pageSize))
		var pg page[T]
		if err := p.get(ctx, path, v, &pg); err != nil {
			return nil, err
		}
		all = append(all, pg.Items...)
		if len(pg.Items) == 0 || len(all) >= pg.Total {
			return all, nil
		}
	}
	return nil, fmt.Errorf("more than %d pages", maxPages)
}

// StatusError is a non-2xx answer of the admin API.
type StatusError struct {
	Status  int
	Code    string
	Message string
	// RetryAfter is the Retry-After of a 429 or 503.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("panel answered %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("panel answered %d", e.Status)
}

func isStatus(err error, status int) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == status
}

func (p *Provider) get(ctx context.Context, path string, q url.Values, out any) error {
	u := *p.base
	u.Path += path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		// url.Error carries the URL (no token: it travels in a header).
		return err
	}
	defer resp.Body.Close()
	p.noteClock(resp)
	body := io.LimitReader(resp.Body, 64<<20)
	if resp.StatusCode/100 != 2 {
		se := &StatusError{Status: resp.StatusCode}
		var eb struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&eb) == nil {
			se.Code, se.Message = eb.Error.Code, eb.Error.Message
		}
		return se
	}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// Ref is a panel object named by ID and name.
type Ref struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type userRef struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

// deviceDTO is components.schemas.Device of the admin API.
type deviceDTO struct {
	RustdeskID      string     `json:"rustdesk_id"`
	Hostname        string     `json:"hostname"`
	OS              string     `json:"os"`
	OSFamily        string     `json:"os_family"`
	CPU             string     `json:"cpu"`
	Memory          string     `json:"memory"`
	OSUsername      string     `json:"os_username"`
	ClientVersion   string     `json:"client_version"`
	Alias           string     `json:"alias"`
	Note            string     `json:"note"`
	Owner           *userRef   `json:"owner"`
	DeviceGroup     *Ref       `json:"device_group"`
	Strategy        *Ref       `json:"strategy"`
	Online          bool       `json:"online"`
	NotRegistered   bool       `json:"not_registered"`
	OnlineSince     *time.Time `json:"online_since"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	LastSeenIP      *string    `json:"last_seen_ip"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at"`
}

func (d *deviceDTO) device() inventory.Device {
	out := inventory.Device{
		ID: d.RustdeskID, Alias: d.Alias, Hostname: d.Hostname, OS: d.OS, OSFamily: d.OSFamily,
		OSUser: d.OSUsername, CPU: d.CPU, Memory: d.Memory, ClientVersion: d.ClientVersion, Note: d.Note,
		Presence: inventory.Presence{Known: true, Online: d.Online, Since: d.OnlineSince,
			LastSeen: d.LastSeenAt, NotRegistered: d.NotRegistered},
	}
	if out.OSFamily == "" {
		out.OSFamily = inventory.OSFamily(d.OS)
	}
	if d.LastSeenIP != nil {
		out.Presence.LastIP = *d.LastSeenIP
	}
	if d.Owner != nil {
		out.Owner = d.Owner.Username
	}
	if d.DeviceGroup != nil {
		out.Group = d.DeviceGroup.Name
	}
	if d.Strategy != nil {
		out.Strategy = d.Strategy.Name
	}
	return out
}

type groupDTO struct {
	Name        string `json:"name"`
	Note        string `json:"note"`
	DeviceCount int    `json:"device_count"`
	Strategy    *Ref   `json:"strategy"`
}

type bookDTO struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	IsPersonal         bool   `json:"is_personal"`
	EntryCount         int    `json:"entry_count"`
	HasDefaultPassword bool   `json:"has_default_password"`
}

type entryDTO struct {
	RustdeskID  string   `json:"rustdesk_id"`
	Alias       string   `json:"alias"`
	OSUsername  string   `json:"os_username"`
	Hostname    string   `json:"hostname"`
	Platform    string   `json:"platform"`
	Tags        []string `json:"tags"`
	HasPassword bool     `json:"has_password"`
}
