// Package rdpro reads the fleet inventory from RustDesk Server Pro's HTTP API
// with a console API token (Settings → Tokens). The token needs the Device
// permission, plus Device Group and Address Book for groups and tags; the
// provider only sends GET requests, so read access is enough.
//
// The API is not formally documented. Paths, parameters and fields follow
// the official scripts in rustdesk/rustdesk res/ (devices.py,
// device-groups.py, ab.py) and the client's address book model. The device
// list carries no online flag the scripts rely on, so Presence stays
// unknown here and comes from an hbbs OnlineRequest instead; last_online
// becomes Presence.LastSeen.
package rdpro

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
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// Name is the provider name in inventory.Device.Sources.
const Name = "rdpro"

const (
	pageSize = 100
	maxPages = 2000
)

// Provider reads one RustDesk Server Pro.
type Provider struct {
	base   *url.URL
	token  string
	client *http.Client
	// SkipBooks turns off shared address book reads (tags, aliases).
	SkipBooks bool
}

// New returns a provider for the Pro API server at baseURL (the console
// address, e.g. https://rustdesk.example:21114) using a console API token.
func New(baseURL, token string, client *http.Client) (*Provider, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("rdpro: bad API server URL (want http(s)://host[:port])")
	}
	if token == "" {
		return nil, errors.New("rdpro: API token is empty")
	}
	u.Path = strings.TrimSuffix(u.Path, "/api")
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Provider{base: u, token: token, client: client}, nil
}

// Name implements inventory.Provider.
func (p *Provider) Name() string { return Name }

// Fetch implements inventory.Provider.
func (p *Provider) Fetch(ctx context.Context) (*inventory.Snapshot, error) {
	devs, err := listAll[deviceDTO](ctx, p, "/api/devices", nil)
	if err != nil {
		return nil, fmt.Errorf("devices: %w", err)
	}
	snap := &inventory.Snapshot{Devices: make([]inventory.Device, 0, len(devs))}
	for _, d := range devs {
		snap.Devices = append(snap.Devices, d.device())
	}

	groups, err := listAll[groupDTO](ctx, p, "/api/device-groups", nil)
	switch {
	case err == nil:
		count := map[string]int{}
		for _, d := range snap.Devices {
			count[d.Group]++
		}
		for _, g := range groups {
			snap.Groups = append(snap.Groups, inventory.Group{Name: g.Name, Note: g.Note,
				Devices: count[g.Name], Source: Name})
		}
	case isPermission(err):
		// The token lacks Device Group permission: groups still show per device.
	default:
		return nil, fmt.Errorf("device groups: %w", err)
	}

	if !p.SkipBooks {
		entries, err := p.bookEntries(ctx)
		switch {
		case err == nil:
			snap.Devices = append(snap.Devices, entries...)
		case isPermission(err):
		default:
			return nil, fmt.Errorf("address books: %w", err)
		}
	}
	return snap, nil
}

func (p *Provider) bookEntries(ctx context.Context) ([]inventory.Device, error) {
	books, err := listAll[bookDTO](ctx, p, "/api/ab/shared/profiles", nil)
	if err != nil {
		return nil, err
	}
	var out []inventory.Device
	for _, b := range books {
		peers, err := listAll[peerDTO](ctx, p, "/api/ab/peers", url.Values{"ab": {b.GUID}})
		if err != nil {
			return nil, fmt.Errorf("book %q: %w", b.Name, err)
		}
		for _, e := range peers {
			out = append(out, inventory.Device{
				ID: e.ID, Alias: e.Alias, Hostname: e.Hostname, OS: e.Platform,
				OSFamily: inventory.OSFamily(e.Platform), OSUser: e.Username, Note: e.Note,
				Group: e.DeviceGroupName, Tags: e.Tags, Books: []string{b.Name},
				HasPassword: e.Password.set() || e.Hash.set(),
			})
		}
	}
	return out, nil
}

// page is the Pro list envelope. A 200 answer may still carry "error".
type page[T any] struct {
	Data  []T    `json:"data"`
	Total int    `json:"total"`
	Error string `json:"error"`
}

func listAll[T any](ctx context.Context, p *Provider, path string, q url.Values) ([]T, error) {
	var all []T
	for cur := 1; cur <= maxPages; cur++ {
		v := url.Values{}
		for k, vs := range q {
			v[k] = vs
		}
		v.Set("current", strconv.Itoa(cur))
		v.Set("pageSize", strconv.Itoa(pageSize))
		var pg page[T]
		if err := p.get(ctx, path, v, &pg); err != nil {
			return nil, err
		}
		if pg.Error != "" {
			return nil, &APIError{Status: http.StatusOK, Message: pg.Error}
		}
		all = append(all, pg.Data...)
		if len(pg.Data) < pageSize || cur*pageSize >= pg.Total {
			return all, nil
		}
	}
	return nil, fmt.Errorf("more than %d pages", maxPages)
}

// APIError is a failed Pro API answer: a non-2xx status or {"error": "..."}.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("server answered %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("server answered %d", e.Status)
}

// isPermission: the token lacks the permission for this resource.
func isPermission(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	if ae.Status == http.StatusForbidden {
		return true
	}
	m := strings.ToLower(ae.Message)
	return strings.Contains(m, "permission") || strings.Contains(m, "forbidden") || strings.Contains(m, "denied")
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
		return err
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, 64<<20)
	if resp.StatusCode/100 != 2 {
		ae := &APIError{Status: resp.StatusCode}
		var eb struct {
			Error string `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(body, 64<<10)).Decode(&eb) == nil {
			ae.Message = eb.Error
		}
		return ae
	}
	if err := json.NewDecoder(body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// secret is a credential field that is only checked for presence: the
// value is dropped while decoding and never kept.
type secret bool

func (s *secret) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	str, ok := v.(string)
	*s = secret(ok && str != "")
	return nil
}

func (s secret) set() bool { return bool(s) }

type deviceDTO struct {
	ID   string `json:"id"`
	GUID string `json:"guid"`
	Info struct {
		OS         string `json:"os"`
		Username   string `json:"username"`
		DeviceName string `json:"device_name"`
		CPU        string `json:"cpu"`
		Memory     string `json:"memory"`
		Version    string `json:"version"`
	} `json:"info"`
	UserName        string `json:"user_name"`
	DeviceGroupName string `json:"device_group_name"`
	Strategy        string `json:"strategy_name"`
	Note            string `json:"note"`
	LastOnline      string `json:"last_online"`
}

func (d *deviceDTO) device() inventory.Device {
	out := inventory.Device{
		ID: d.ID, Hostname: d.Info.DeviceName, OS: d.Info.OS, OSFamily: inventory.OSFamily(d.Info.OS),
		OSUser: d.Info.Username, CPU: d.Info.CPU, Memory: d.Info.Memory, ClientVersion: d.Info.Version,
		Owner: d.UserName, Group: d.DeviceGroupName, Strategy: d.Strategy, Note: d.Note,
	}
	if t, ok := parseLastOnline(d.LastOnline); ok {
		out.Presence.LastSeen = &t
	}
	return out
}

// parseLastOnline reads "YYYY-MM-DDTHH:MM:SS[.fff]" in UTC, the format
// devices.py parses.
func parseLastOnline(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true
	}
	s, _, _ = strings.Cut(s, ".")
	t, err := time.ParseInLocation("2006-01-02T15:04:05", s, time.UTC)
	return t, err == nil
}

type groupDTO struct {
	GUID string `json:"guid"`
	Name string `json:"name"`
	Note string `json:"note"`
}

type bookDTO struct {
	GUID string `json:"guid"`
	Name string `json:"name"`
}

type peerDTO struct {
	ID              string   `json:"id"`
	Alias           string   `json:"alias"`
	Hostname        string   `json:"hostname"`
	Platform        string   `json:"platform"`
	Username        string   `json:"username"`
	Note            string   `json:"note"`
	Tags            []string `json:"tags"`
	DeviceGroupName string   `json:"device_group_name"`
	Password        secret   `json:"password"`
	Hash            secret   `json:"hash"`
}
