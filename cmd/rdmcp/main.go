// Command rdmcp is an MCP server that gives an AI agent a fleet of computers
// reached through RustDesk.
//
//	rdmcp serve  [--config FILE]   run the MCP server on stdio
//	rdmcp check  [--config FILE]   load the config, read the inventory, print a summary
//	rdmcp version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	rdconfig "github.com/bropines/rdcli/pkg/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/audit"
	"github.com/bropines/rdmcp/pkg/config"
	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/facts"
	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/inventory/rdpanel"
	"github.com/bropines/rdmcp/pkg/inventory/rdpro"
	"github.com/bropines/rdmcp/pkg/jobs"
	"github.com/bropines/rdmcp/pkg/policy"
	"github.com/bropines/rdmcp/pkg/runbook"
	"github.com/bropines/rdmcp/pkg/server"
	"github.com/bropines/rdmcp/pkg/targets"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("rdmcp "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file (default $RDMCP_CONFIG or <user config dir>/rdmcp/rdmcp.yaml)")
	once := fs.Bool("once", false, "watch: run once, print the report and exit")
	every := fs.Duration("every", 0, "watch: interval (default watch.every or 6h)")
	httpAddr := fs.String("http", "", "serve: MCP over HTTP on this address (e.g. 127.0.0.1:8765) instead of stdio")
	switch cmd {
	case "token":
		return tokenCmd(rest, stdout, stderr)
	case "init":
		return initCmd(rest, stdout, stderr)
	case "service":
		return serviceCmd(rest, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "rdmcp", Version)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	case "serve", "check", "watch":
	default:
		fmt.Fprintf(stderr, "rdmcp: unknown command %q\n", cmd)
		usage(stderr)
		return 2
	}
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// stdout carries the MCP protocol in serve: logs go to stderr only.
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	app, err := build(*cfgPath, log)
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	defer app.close()

	switch cmd {
	case "check":
		return check(ctx, app, stdout, stderr)
	case "watch":
		return watchCmd(ctx, app, *once, *every, log, stdout, stderr)
	default:
		if *httpAddr != "" {
			return serveHTTP(ctx, app, *httpAddr, log, stderr)
		}
		err = app.srv.MCP().Run(ctx, &mcp.StdioTransport{})
		if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
			fmt.Fprintln(stderr, "rdmcp:", err)
			return 1
		}
		return 0
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `rdmcp: an MCP server for a fleet of RustDesk computers

usage:
  rdmcp init --panel URL [--rustdesk-config STRING] [--proxy none]   write a starting config (read only)
  rdmcp serve [--config FILE]   run the MCP server on stdio (for Claude Code, Claude Desktop, ...)
  rdmcp serve --http ADDR       run it over HTTP at ADDR/mcp, for clients on other machines
  rdmcp token add|remove NAME   make or revoke a token for the HTTP mode
  rdmcp service install --http ADDR | uninstall | status   Windows service (opt-in)
  rdmcp check [--config FILE]   check the config and the inventory, print a summary
  rdmcp watch [--once] [--every 6h]   collect facts on a schedule and report what needs a look (read only)
  rdmcp version
`)
}

type app struct {
	panel *rdpanel.Provider
	cfg   *config.Config
	srv   *server.Server
	audit *audit.Log
	jobs  *jobs.Manager
	conn  *connect.Connector
	// shipping the journal to the panel, when on
	shipStop func()
	shipDone chan struct{}
}

func (a *app) close() {
	a.srv.CloseForwardings()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a.jobs.Shutdown(ctx)
	if a.conn != nil {
		a.conn.Close()
	}
	if a.shipStop != nil {
		a.shipStop()
		<-a.shipDone
	}
	a.audit.Close()
}

func build(path string, log *slog.Logger) (*app, error) {
	if path == "" {
		var err error
		if path, err = config.DefaultPath(); err != nil {
			return nil, err
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	// rdcli reaches the panel's client API (address books) too: with the
	// same HTTP client, so the panel's proxy choice holds there.
	var rdHTTP *http.Client

	var providers []inventory.Provider
	var panel *rdpanel.Provider
	if s := cfg.Inventory.RDPanel; s != nil {
		tok, err := cfg.Token(s)
		if err != nil {
			return nil, fmt.Errorf("inventory.rdpanel: %w", err)
		}
		hc, err := s.HTTPClient()
		if err != nil {
			return nil, fmt.Errorf("inventory.rdpanel: %w", err)
		}
		rdHTTP = hc
		p, err := rdpanel.New(s.URL, tok, hc)
		if err != nil {
			return nil, err
		}
		p.SkipBooks, p.Admin = s.SkipBooks, s.Admin
		panel = p
		providers = append(providers, p)
	}
	if s := cfg.Inventory.RDPro; s != nil {
		tok, err := cfg.Token(s)
		if err != nil {
			return nil, fmt.Errorf("inventory.rdpro: %w", err)
		}
		hc, err := s.HTTPClient()
		if err != nil {
			return nil, fmt.Errorf("inventory.rdpro: %w", err)
		}
		p, err := rdpro.New(s.URL, tok, hc)
		if err != nil {
			return nil, err
		}
		p.SkipBooks = s.SkipBooks
		providers = append(providers, p)
	}

	fs, err := facts.Open(cfg.FactsPath())
	if err != nil {
		return nil, fmt.Errorf("facts: %w", err)
	}
	rbs, err := runbook.Load(cfg.RunbooksDir())
	if err != nil {
		return nil, err
	}
	outbox, inbox := cfg.FilesDirs()
	for _, d := range []string{outbox, inbox} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("files: %w", err)
		}
	}
	res := &targets.Resolver{Facts: fs.Get, Saved: func(name string) (string, error) {
		if s, ok := cfg.Saved[name]; ok {
			return s, nil
		}
		return "", fmt.Errorf("no saved selector @%s in the config", name)
	}}
	pol := &policy.Policy{MaxTargetsWithoutApproval: cfg.Policy.MaxTargetsWithoutApproval,
		Polite: max(time.Duration(cfg.Policy.Polite), 0)}
	pol.Maintenance, pol.OutsideDeny, _ = cfg.Maintenance(cfg.Policy.Maintenance, cfg.Policy.OutsideMaintenance)
	if panel != nil && !panel.Admin {
		// The panel reports what its rules let the agent do: the second layer.
		pol.Remote = policy.PanelLayer{}
	}
	for i, r := range cfg.Policy.Rules {
		m, err := res.Matcher(r.Targets)
		if err != nil {
			return nil, fmt.Errorf("policy.rules[%d].targets: %w", i, err)
		}
		g, _ := policy.ParseGrants(r.Allow...)
		mw, mdeny, _ := cfg.Maintenance(r.Maintenance, r.OutsideMaintenance)
		pol.Rules = append(pol.Rules, policy.Rule{Selector: r.Targets, Match: policy.MatcherFunc(m),
			Grants: g, AlwaysApprove: r.Approve, Polite: time.Duration(r.Polite), Maintenance: mw, OutsideDeny: mdeny})
	}

	al, err := audit.Open(cfg.AuditPath(), audit.Options{MaxBytes: cfg.Audit.MaxBytes, Keep: cfg.Audit.Keep})
	if err != nil {
		return nil, err
	}
	jm := &jobs.Manager{}
	rdPath := cfg.RDCli.Config
	if rdPath != "" {
		rdPath = cfg.Path(rdPath)
	}
	store, err := rdconfig.Open(rdPath) // "": $RDCLI_CONFIG or rdcli's default
	if err != nil {
		al.Close()
		return nil, fmt.Errorf("rdcli config: %w", err)
	}
	var ts connect.TokenSource
	if panel != nil && !panel.Admin {
		ts = panel // the agent's account signs in; the panel's rules apply
	}
	conn := connect.New(store, cfg.RDCli.Server, ts, connect.Options{Logger: log,
		ConnectTimeout: cfg.Limits.ConnectTimeout.D(0), MaxConnections: cfg.Limits.MaxConnections,
		HTTP: rdHTTP, MaxSessions: cfg.Limits.MaxSessions, Retry: cfg.Limits.Retry, RetryDelay: cfg.Limits.RetryDelay.D(0)})
	var panelApprovals server.PanelApprovals
	if panel != nil {
		panelApprovals = panel
	}
	srv := &server.Server{
		Version:          Version,
		Inventory:        inventory.New(cfg.Inventory.TTL.D(time.Minute), providers...),
		Resolver:         res,
		Snapshots:        &targets.Snapshots{},
		Policy:           pol,
		ApprovalMode:     cfg.Policy.Approvals,
		PanelApprovals:   panelApprovals,
		Audit:            al,
		Jobs:             jm,
		Logger:           log,
		ReplyBudget:      cfg.Limits.ReplyBudget,
		Exec:             conn,
		Facts:            fs,
		Runbooks:         rbs,
		Files:            server.Files{Outbox: outbox, Inbox: inbox},
		WatchDir:         cfg.WatchDir(),
		PanelPendingPath: cfg.Path("panel-approvals.json"),
		Limits: server.Limits{ExecTimeout: cfg.Limits.ExecTimeout.D(0), MaxExecTimeout: cfg.Limits.MaxExecTimeout.D(0),
			Parallel: cfg.Limits.Parallel, MaxOutput: cfg.Limits.MaxOutput},
	}
	a := &app{panel: panel, cfg: cfg, srv: srv, audit: al, jobs: jm, conn: conn}
	if cfg.Audit.Panel {
		if panel == nil {
			a.close()
			return nil, errors.New("audit.panel needs inventory.rdpanel")
		}
		sh := &audit.Shipper{Path: cfg.AuditPath(), Logger: log, Send: panelSend(panel)}
		ctx, cancel := context.WithCancel(context.Background())
		a.shipStop, a.shipDone = cancel, make(chan struct{})
		go func() { defer close(a.shipDone); sh.Run(ctx) }()
	}
	return a, nil
}

func check(ctx context.Context, a *app, stdout, stderr io.Writer) int {
	v, err := a.srv.Inventory.Refresh(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	fmt.Fprintf(stdout, "config: ok\naudit journal: %s\ninventory: %d devices, %d groups\n",
		a.cfg.AuditPath(), len(v.Devices), len(v.Groups))
	bySource := map[string]int{}
	for _, d := range v.Devices {
		for _, s := range d.Sources {
			bySource[s]++
		}
	}
	for s, n := range bySource {
		fmt.Fprintf(stdout, "  %s: %d devices\n", s, n)
	}
	for _, e := range v.Errors {
		fmt.Fprintf(stdout, "  WARNING %s: %s\n", e.Provider, e.Error)
	}
	warn := 0
	if a.panel != nil {
		me, err := a.panel.Me(ctx)
		switch {
		case err != nil:
			fmt.Fprintf(stdout, "panel account: WARNING %v\n", err)
			warn++
		default:
			mode := "access (panel rules apply: second policy layer on)"
			switch {
			case a.panel.Admin:
				mode = "admin (panel rules do NOT apply to admins: second policy layer off)"
			case me.Role == "admin":
				mode = "access (the account is an admin: panel rules do not restrict it, only the local rules do)"
			}
			kind := "user"
			if me.IsService {
				kind = "service account"
			}
			fmt.Fprintf(stdout, "panel account: %s (%s), role %s, token scope %s, mode %s\n", me.Username, kind, me.Role, me.Scope, mode)
			if !me.IsService && me.Role != "admin" {
				fmt.Fprintln(stdout, "  note: a service account (no password, no interactive login) suits an agent better: create one in the panel and issue its token with scope connect")
			}
			if me.Role == "admin" && !a.panel.Admin {
				fmt.Fprintln(stdout, "  WARNING: the agent is a panel admin; connection rules never restrict admins. Use a separate non-admin user.")
				warn++
			}
			if me.AccessWindows {
				line := "  access windows: on (every connection needs a window approved in the panel; scheduled runs skip devices without one)"
				if a.srv.PanelApprovals == nil {
					line += "\n  WARNING: approvals do not go through the panel (policy.approvals: elicitation), so no window can be opened"
					warn++
				}
				fmt.Fprintln(stdout, line)
			}
			if me.Scope != "connect" && me.Scope != "write" {
				fmt.Fprintln(stdout, "  WARNING: the token cannot mint client tokens (scope connect needed to reach devices)")
				warn++
			}
		}
		causes := map[string]int{}
		for _, d := range v.Devices {
			if d.Access != nil {
				causes[d.Access.Cause]++
			}
		}
		if len(causes) > 0 {
			fmt.Fprintf(stdout, "  access causes: %v\n", causes)
		}
		if causes["no_rules"] > 0 {
			fmt.Fprintln(stdout, "  NOTE: the panel has no connection rules: every account may connect, but a non-admin one still needs the device password from an address book it can read (share a book with the passwords to this account).")
		}
		if a.cfg.Inventory.RDPro != nil && !a.panel.Admin {
			fmt.Fprintln(stdout, "  NOTE: RustDesk Pro devices carry no panel access; the panel layer denies actions on them")
		}
	}
	prof := a.cfg.RDCli.Server
	if prof == "" {
		prof = "(default)"
	}
	if _, err := a.conn.Profile(ctx); err != nil {
		fmt.Fprintf(stdout, "devices: WARNING cannot reach devices: %v\n", err)
		warn++
	} else {
		via := "the profile's own login"
		if a.conn.Panel != nil {
			via = "a panel client token (minted ok)"
		}
		fmt.Fprintf(stdout, "devices: reached through rdcli server profile %s, signed in with %s\n", prof, via)
	}
	var rules []string
	for _, r := range a.srv.Policy.Rules {
		rules = append(rules, fmt.Sprintf("%s → %v", r.Selector, r.Grants.List()))
	}
	if len(rules) == 0 {
		rules = []string{"(no rules: read only everywhere)"}
	}
	fmt.Fprintf(stdout, "policy:\n  %s\n", strings.Join(rules, "\n  "))
	fmt.Fprintf(stdout, "runbooks: %d (%s; files in %s)\n", len(a.srv.Runbooks), strings.Join(a.srv.Runbooks.Names(), ", "), a.cfg.RunbooksDir())
	if len(v.Errors) > 0 || warn > 0 {
		return 1
	}
	return 0
}

// panelSend posts journal records to the panel, waiting as it asks on 429.
func panelSend(p *rdpanel.Provider) func(ctx context.Context, recs []json.RawMessage) error {
	return func(ctx context.Context, recs []json.RawMessage) error {
		_, _, err := p.PostAudit(ctx, recs)
		var se *rdpanel.StatusError
		if errors.As(err, &se) && se.Status == http.StatusTooManyRequests {
			return &audit.RetryError{After: max(se.RetryAfter, 10*time.Second), Err: err}
		}
		return err
	}
}
