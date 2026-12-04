// Package config reads rdmcp.yaml: where the inventory comes from, the local
// access policy, limits and the audit journal.
//
// Secrets never live in this file. API tokens are named by token_file or
// token_env; a literal "token:" key is refused so that a config can be shared
// or committed without leaking access.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/bropines/rdmcp/pkg/policy"
)

// Config is rdmcp.yaml.
type Config struct {
	Inventory Inventory `yaml:"inventory"`
	RDCli     RDCli     `yaml:"rdcli"`
	Policy    Policy    `yaml:"policy"`
	Limits    Limits    `yaml:"limits"`
	Audit     Audit     `yaml:"audit"`
	Facts     Facts     `yaml:"facts"`
	Runbooks  Runbooks  `yaml:"runbooks"`
	Files     Files     `yaml:"files"`
	HTTP      HTTP      `yaml:"http"`
	Watch     Watch     `yaml:"watch"`
	// Saved are named selectors, used as @name.
	Saved map[string]string `yaml:"saved"`

	dir string // the file's directory, for relative paths
}

// Inventory lists the providers; at least one is required.
type Inventory struct {
	RDPanel *Source  `yaml:"rdpanel"`
	RDPro   *Source  `yaml:"rdpro"`
	TTL     Duration `yaml:"ttl"` // default 1m
}

// Source is one panel or Pro server.
type Source struct {
	URL       string `yaml:"url"`
	TokenFile string `yaml:"token_file"`
	TokenEnv  string `yaml:"token_env"`
	SkipBooks bool   `yaml:"skip_address_books"`
	// Admin (rdpanel only) reads the admin inventory instead of
	// /auth/me/access. The panel's connection rules do not apply to admins,
	// so the panel layer of the policy is off in this mode.
	Admin bool `yaml:"admin"`
	// Proxy: "" follows HTTPS_PROXY/NO_PROXY, "none" goes direct, or a proxy URL.
	Proxy string `yaml:"proxy"`
}

// RDCli says how devices are reached: rdcli's config holds the server
// profiles (rendezvous, relay, key) and remembered hashes.
type RDCli struct {
	Config string `yaml:"config"` // "": $RDCLI_CONFIG or rdcli's default path
	Server string `yaml:"server"` // profile name; "": the default profile
}

// Policy is the local access layer.
type Policy struct {
	MaxTargetsWithoutApproval int `yaml:"max_targets_without_approval"`
	// Approvals: where a human approves. auto (default): the MCP client
	// when it can ask its user, else RD Panel; elicitation; panel.
	Approvals string `yaml:"approvals"`
	// Polite: commands run only when nobody touched the device for this long
	// (polite mode, Windows and macOS). Unset: off.
	Polite Duration `yaml:"polite"`
	// Maintenance: "Mon-Fri 20:00-07:00; Sat,Sun 00:00-24:00": changes run only
	// inside. OutsideMaintenance: approve (default) or deny. Timezone: IANA
	// name for the windows (default the machine's).
	Maintenance        string `yaml:"maintenance"`
	OutsideMaintenance string `yaml:"outside_maintenance"`
	Timezone           string `yaml:"timezone"`
	Rules              []Rule `yaml:"rules"`
}

// Rule grants levels on the devices its selector matches; first match wins.
type Rule struct {
	Targets string   `yaml:"targets"`
	Allow   []string `yaml:"allow"`
	Approve bool     `yaml:"approve"` // always ask a human for non-read actions here
	// Polite overrides policy.polite on these devices ("off" turns it off).
	Polite Duration `yaml:"polite"`
	// Maintenance and OutsideMaintenance override the policy's on these devices.
	Maintenance        string `yaml:"maintenance"`
	OutsideMaintenance string `yaml:"outside_maintenance"`
}

// Limits bound fan-outs.
type Limits struct {
	Parallel       int      `yaml:"parallel"`        // per job, default 8
	MaxConnections int      `yaml:"max_connections"` // per process, default 32
	ExecTimeout    Duration `yaml:"exec_timeout"`    // default 60s
	MaxExecTimeout Duration `yaml:"max_exec_timeout"`
	ConnectTimeout Duration `yaml:"connect_timeout"` // default 20s
	MaxOutput      int      `yaml:"max_output"`      // bytes kept per device, default 256 KiB
	ReplyBudget    int      `yaml:"reply_budget"`    // characters of output in one reply, default 20000
	MaxSessions    int      `yaml:"max_sessions"`    // RustDesk sessions kept open, default 64
	Retry          int      `yaml:"retry"`           // retries for devices not reached, default 1, -1 none
	RetryDelay     Duration `yaml:"retry_delay"`     // default 5s
}

// Audit is the journal.
type Audit struct {
	Path     string `yaml:"path"`      // default <config dir>/audit.jsonl
	MaxBytes int64  `yaml:"max_bytes"` // rotation size
	Keep     int    `yaml:"keep"`
	// Panel copies the journal to RD Panel (/audit/external), where admins
	// see the agent's actions next to the panel's own audit log.
	Panel bool `yaml:"panel"`
}

// Facts is where collected facts are kept.
type Facts struct {
	Path string `yaml:"path"` // default <config dir>/facts.json
}

// Watch is rdmcp watch: facts on a schedule and checks written as selectors.
type Watch struct {
	Targets string       `yaml:"targets"` // default all
	Every   Duration     `yaml:"every"`   // default 6h
	Webhook string       `yaml:"webhook"` // POST the report as JSON when a check matched
	Dir     string       `yaml:"dir"`     // default <config dir>/watch
	Checks  []WatchCheck `yaml:"checks"`  // default: the built-in checks
}

// WatchCheck is one check: a name and a selector.
type WatchCheck struct {
	Name     string `yaml:"name"`
	Selector string `yaml:"selector"`
}

// HTTP is the HTTP mode (rdmcp serve --http ADDR): MCP over streamable HTTP for
// clients on other machines, each with its own token.
type HTTP struct {
	TokensFile string `yaml:"tokens_file"` // default <config dir>/http.tokens
	TLSCert    string `yaml:"tls_cert"`
	TLSKey     string `yaml:"tls_key"`
}

// Files are the folders of fleet_push (outbox: the only place it uploads
// from) and fleet_pull (inbox).
type Files struct {
	Outbox string `yaml:"outbox"` // default <config dir>/files/outbox
	Inbox  string `yaml:"inbox"`  // default <config dir>/files/inbox
}

// Runbooks says where runbook files live (the built-in ones are always there).
type Runbooks struct {
	Dir string `yaml:"dir"` // default <config dir>/runbooks
}

// Duration is a time.Duration written like "90s" or "10m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "off" || n.Value == "false" {
		*d = -1 // explicitly off (polite)
		return nil
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %v", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// D returns the duration, or def when unset.
func (d Duration) D(def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return time.Duration(d)
}

// DefaultPath is where rdmcp looks without --config: $RDMCP_CONFIG, else
// <user config dir>/rdmcp/rdmcp.yaml.
func DefaultPath() (string, error) {
	if p := os.Getenv("RDMCP_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "rdmcp", "rdmcp.yaml"), nil
}

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c.dir = filepath.Dir(abs)
	return c, nil
}

// Parse reads and validates config text; unknown keys are errors.
func Parse(b []byte) (*Config, error) {
	if err := refuseLiteralSecrets(b); err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// refuseLiteralSecrets rejects token:/password: keys anywhere in the file.
func refuseLiteralSecrets(b []byte) error {
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		return err
	}
	var walk func(n *yaml.Node) error
	walk = func(n *yaml.Node) error {
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := strings.ToLower(n.Content[i].Value)
				if k == "token" || k == "password" || k == "api_key" || k == "secret" {
					return fmt.Errorf("line %d: %q holds a secret in the config; use token_file or token_env",
						n.Content[i].Line, n.Content[i].Value)
				}
			}
		}
		for _, c := range n.Content {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(&root)
}

func (c *Config) validate() error {
	switch c.Policy.Approvals {
	case "", "auto", "elicitation":
	case "panel":
		if c.Inventory.RDPanel == nil {
			return errors.New("policy.approvals: panel needs inventory.rdpanel")
		}
	default:
		return fmt.Errorf("policy.approvals: want auto, elicitation or panel, not %q", c.Policy.Approvals)
	}
	if c.Inventory.RDPanel == nil && c.Inventory.RDPro == nil {
		return errors.New("inventory: configure rdpanel or rdpro")
	}
	for name, s := range map[string]*Source{"rdpanel": c.Inventory.RDPanel, "rdpro": c.Inventory.RDPro} {
		if s == nil {
			continue
		}
		if s.URL == "" {
			return fmt.Errorf("inventory.%s.url is required", name)
		}
		if (s.TokenFile == "") == (s.TokenEnv == "") {
			return fmt.Errorf("inventory.%s: set exactly one of token_file and token_env", name)
		}
	}
	if _, _, err := c.Maintenance(c.Policy.Maintenance, c.Policy.OutsideMaintenance); err != nil {
		return fmt.Errorf("policy.maintenance: %v", err)
	}
	for i, r := range c.Policy.Rules {
		if _, _, err := c.Maintenance(r.Maintenance, r.OutsideMaintenance); err != nil {
			return fmt.Errorf("policy.rules[%d].maintenance: %v", i, err)
		}
	}
	for i, r := range c.Policy.Rules {
		if strings.TrimSpace(r.Targets) == "" {
			return fmt.Errorf("policy.rules[%d]: targets is required", i)
		}
		if _, err := policy.ParseGrants(r.Allow...); err != nil {
			return fmt.Errorf("policy.rules[%d]: %v", i, err)
		}
	}
	if c.Limits.MaxExecTimeout > 0 && c.Limits.ExecTimeout > c.Limits.MaxExecTimeout {
		return errors.New("limits: exec_timeout is above max_exec_timeout")
	}
	return nil
}

// Token reads a source's API token from its file or environment variable.
func (c *Config) Token(s *Source) (string, error) {
	var tok string
	switch {
	case s.TokenEnv != "":
		tok = os.Getenv(s.TokenEnv)
		if tok == "" {
			return "", fmt.Errorf("environment variable %s is empty", s.TokenEnv)
		}
	default:
		b, err := os.ReadFile(c.Path(s.TokenFile))
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		tok = strings.TrimSpace(string(b))
		if tok == "" {
			return "", fmt.Errorf("token file %s is empty", s.TokenFile)
		}
	}
	return tok, nil
}

// Path resolves p against the config's directory; "~/" means home.
func (c *Config) Path(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	if filepath.IsAbs(p) || c.dir == "" {
		return p
	}
	return filepath.Join(c.dir, p)
}

// AuditPath is the journal file.
func (c *Config) AuditPath() string {
	if c.Audit.Path != "" {
		return c.Path(c.Audit.Path)
	}
	return c.Path("audit.jsonl")
}

// FactsPath is the facts file.
func (c *Config) FactsPath() string {
	if c.Facts.Path != "" {
		return c.Path(c.Facts.Path)
	}
	return c.Path("facts.json")
}

// RunbooksDir is the directory of runbook files.
func (c *Config) RunbooksDir() string {
	if c.Runbooks.Dir != "" {
		return c.Path(c.Runbooks.Dir)
	}
	return filepath.Join(c.dir, "runbooks")
}

// FilesDirs are the outbox and inbox folders.
func (c *Config) FilesDirs() (outbox, inbox string) {
	outbox, inbox = filepath.Join(c.dir, "files", "outbox"), filepath.Join(c.dir, "files", "inbox")
	if c.Files.Outbox != "" {
		outbox = c.Path(c.Files.Outbox)
	}
	if c.Files.Inbox != "" {
		inbox = c.Path(c.Files.Inbox)
	}
	return outbox, inbox
}

// TokensPath is the HTTP mode's tokens file.
func (c *Config) TokensPath() string {
	if c.HTTP.TokensFile != "" {
		return c.Path(c.HTTP.TokensFile)
	}
	return filepath.Join(c.dir, "http.tokens")
}

// Location is the time zone of the maintenance windows.
func (c *Config) Location() (*time.Location, error) {
	if c.Policy.Timezone == "" {
		return time.Local, nil
	}
	return time.LoadLocation(c.Policy.Timezone)
}

// Maintenance parses a maintenance setting: the windows (unset when text
// is empty) and whether changes are refused outside them.
func (c *Config) Maintenance(text, outside string) (policy.Windows, bool, error) {
	var deny bool
	switch outside {
	case "", "approve":
	case "deny":
		deny = true
	default:
		return policy.Windows{}, false, fmt.Errorf("outside_maintenance %q: want approve or deny", outside)
	}
	if strings.TrimSpace(text) == "" {
		return policy.Windows{}, deny, nil
	}
	loc, err := c.Location()
	if err != nil {
		return policy.Windows{}, false, fmt.Errorf("timezone: %w", err)
	}
	w, err := policy.ParseWindows(text, loc)
	return w, deny, err
}

// WatchDir is where watch reports are written.
func (c *Config) WatchDir() string {
	if c.Watch.Dir != "" {
		return c.Path(c.Watch.Dir)
	}
	return filepath.Join(c.dir, "watch")
}
