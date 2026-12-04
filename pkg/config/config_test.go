package config

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const good = `
inventory:
  rdpanel:
    url: https://panel.example
    token_file: panel.token
  ttl: 2m
rdcli:
  server: office
policy:
  max_targets_without_approval: 3
  rules:
    - targets: "group:Тест"
      allow: [exec, write]
    - targets: "group:Бухгалтерия"
      allow: ["runbook:clean-temp"]
      approve: true
limits:
  exec_timeout: 30s
saved:
  kassy: "tag:kassa os:windows"
`

func TestParseGood(t *testing.T) {
	c, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Inventory.TTL.D(0) != 2*time.Minute || c.Limits.ExecTimeout.D(0) != 30*time.Second ||
		c.Limits.ConnectTimeout.D(20*time.Second) != 20*time.Second {
		t.Errorf("durations %+v %+v", c.Inventory, c.Limits)
	}
	if len(c.Policy.Rules) != 2 || !c.Policy.Rules[1].Approve || c.Saved["kassy"] == "" {
		t.Errorf("policy %+v", c.Policy)
	}
}

func TestParseBad(t *testing.T) {
	cases := map[string]string{
		"literal token": "inventory:\n  rdpanel:\n    url: https://x\n    token: rdp_abc\n",
		"no provider":   "limits:\n  parallel: 3\n",
		"two tokens":    "inventory:\n  rdpanel:\n    url: https://x\n    token_file: a\n    token_env: B\n",
		"unknown key":   "inventory:\n  rdpanel:\n    url: https://x\n    token_env: B\n  colour: red\n",
		"bad level":     "inventory:\n  rdpro:\n    url: https://x\n    token_env: B\npolicy:\n  rules:\n    - targets: all\n      allow: [root]\n",
		"bad duration":  "inventory:\n  rdpro:\n    url: https://x\n    token_env: B\n  ttl: soon\n",
	}
	for name, text := range cases {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTokenAndPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rdmcp.yaml")
	os.WriteFile(path, []byte(good), 0o600)
	os.WriteFile(filepath.Join(dir, "panel.token"), []byte("rdp_from_file\n"), 0o600)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := c.Token(c.Inventory.RDPanel)
	if err != nil || tok != "rdp_from_file" {
		t.Fatalf("token %q %v", tok, err)
	}
	if !strings.HasPrefix(c.AuditPath(), dir) {
		t.Errorf("audit path %s", c.AuditPath())
	}
	t.Setenv("RDMCP_TEST_TOKEN", "rdp_env")
	if tok, _ := c.Token(&Source{TokenEnv: "RDMCP_TEST_TOKEN"}); tok != "rdp_env" {
		t.Errorf("env token %q", tok)
	}
	if _, err := c.Token(&Source{TokenEnv: "RDMCP_TEST_UNSET_TOKEN"}); err == nil {
		t.Error("empty env accepted")
	}
}

// The example in docs stays a valid config.
func TestExampleParses(t *testing.T) {
	b, err := os.ReadFile("../../docs/rdmcp.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Policy.Rules) == 0 || c.Facts.Path != "facts.json" {
		t.Fatalf("example: %+v", c)
	}
}

func TestSourceProxy(t *testing.T) {
	for _, p := range []string{"", "none", "http://127.0.0.1:2080"} {
		if _, err := (&Source{Proxy: p}).HTTPClient(); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	c, _ := (&Source{Proxy: "none"}).HTTPClient()
	if c.Transport.(*http.Transport).Proxy != nil {
		t.Error("none kept a proxy")
	}
	if _, err := (&Source{Proxy: "127.0.0.1"}).HTTPClient(); err == nil {
		t.Error("bad proxy accepted")
	}
}
