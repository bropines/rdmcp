package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	rdconfig "github.com/bropines/rdcli/pkg/config"

	"github.com/bropines/rdmcp/pkg/config"
)

// initCmd writes a starting rdmcp.yaml and the RustDesk server profile:
// read-only everywhere plus the read-only facts probe, so nothing can
// change on a device until the operator adds rules.
func initCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rdmcp init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "where to write the config (default $RDMCP_CONFIG or <user config dir>/rdmcp/rdmcp.yaml)")
	panel := fs.String("panel", "", "RD Panel address (its admin host when the panel has split hosts)")
	tokenFile := fs.String("token-file", "panel.token", "file with the agent account's API token (scope connect), relative to the config folder")
	rdString := fs.String("rustdesk-config", "", `RustDesk config string (Settings > Network > ID/Relay server > copy); "" reads the installed client's settings`)
	proxy := fs.String("proxy", "", `panel proxy: "" (environment), none, or a URL`)
	force := fs.Bool("force", false, "overwrite an existing config")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *panel == "" {
		fmt.Fprintln(stderr, "rdmcp init: --panel is required")
		return 2
	}
	path := *cfgPath
	if path == "" {
		var err error
		if path, err = config.DefaultPath(); err != nil {
			fmt.Fprintln(stderr, "rdmcp:", err)
			return 1
		}
	}
	if _, err := os.Stat(path); err == nil && !*force {
		fmt.Fprintf(stderr, "rdmcp init: %s exists (use --force to overwrite)\n", path)
		return 1
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}

	// The RustDesk server profile, in rdcli's config.
	srv, err := serverProfile(*rdString)
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp init:", err)
		return 1
	}
	store, err := rdconfig.Open("")
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp: rdcli config:", err)
		return 1
	}
	if err := store.Update(func(c *rdconfig.Config) error {
		if c.Servers == nil {
			c.Servers = map[string]*rdconfig.Server{}
		}
		if old := c.Servers["rdmcp"]; old != nil {
			srv.Token, srv.User, srv.MyID, srv.UUID = old.Token, old.User, old.MyID, old.UUID
		}
		c.Servers["rdmcp"] = srv
		return nil
	}); err != nil {
		fmt.Fprintln(stderr, "rdmcp: rdcli config:", err)
		return 1
	}

	proxyLine := ""
	if *proxy != "" {
		proxyLine = fmt.Sprintf("    proxy: %s\n", *proxy)
	}
	body := fmt.Sprintf(`# rdmcp.yaml, made by rdmcp init. Reference: docs/rdmcp.example.yaml in the rdmcp repository.
inventory:
  rdpanel:
    url: %s
    token_file: %s
%s  ttl: 1m

rdcli:
  server: rdmcp

policy:
  max_targets_without_approval: 5
  # polite: 10m        # do not run commands on a device someone used in the last 10 minutes
  rules:
    # Add rules for your groups, first match wins, e.g.:
    # - targets: 'group:"Тест"'
    #   allow: [exec, screen, write]
    - targets: all
      allow: ["runbook:facts"]

limits:
  parallel: 8
  exec_timeout: 60s

audit:
  path: audit.jsonl
facts:
  path: facts.json
`, *panel, *tokenFile, proxyLine)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote %s\nRustDesk server profile \"rdmcp\": %s (relay %s)\n", path, srv.IDServer, orNone(srv.Relay))
	tok := *tokenFile
	if !filepath.IsAbs(tok) {
		tok = filepath.Join(dir, tok)
	}
	if _, err := os.Stat(tok); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stdout, "next: save the agent account's API token (scope connect) to %s\n", tok)
	}
	fmt.Fprintln(stdout, "then: rdmcp check, and add policy rules for the groups the agent may act on")
	return 0
}

func serverProfile(s string) (*rdconfig.Server, error) {
	if s != "" {
		return rdconfig.ParseConfigString(strings.TrimSpace(s))
	}
	opts, err := rdconfig.RustDeskOptions("")
	if err != nil {
		return nil, fmt.Errorf("no --rustdesk-config and the RustDesk client's settings cannot be read: %w", err)
	}
	srv := &rdconfig.Server{IDServer: opts["custom-rendezvous-server"], Relay: opts["relay-server"],
		Key: opts["key"], API: opts["api-server"]}
	if srv.IDServer == "" || srv.Key == "" {
		return nil, errors.New("the RustDesk client on this machine has no custom server; pass --rustdesk-config")
	}
	return srv, nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
