package runbook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func TestBuiltin(t *testing.T) {
	s, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"clean-temp", "disk-usage", "reboot", "service-restart"} {
		if s[n] == nil {
			t.Errorf("no built-in %s", n)
		}
	}
	if !s["reboot"].Dangerous || !s["disk-usage"].ReadOnly || s["clean-temp"].ReadOnly {
		t.Error("flags")
	}
}

func TestBindAndCommand(t *testing.T) {
	s, _ := Load("")
	r := s["service-restart"]
	if _, err := r.Bind(map[string]any{}); err == nil {
		t.Error("missing required parameter accepted")
	}
	if _, err := r.Bind(map[string]any{"name": "spooler; rm -rf /"}); err == nil {
		t.Error("pattern not enforced")
	}
	if _, err := r.Bind(map[string]any{"name": "x", "extra": 1}); err == nil {
		t.Error("unknown parameter accepted")
	}
	v, err := r.Bind(map[string]any{"name": "Spooler"})
	if err != nil {
		t.Fatal(err)
	}
	w, ok := r.Command(inventory.OSWindows, v)
	if !ok || !strings.HasPrefix(w, "$p_name='Spooler'\n") {
		t.Fatalf("windows:\n%s", w)
	}

	ct := s["clean-temp"]
	v, err = ct.Bind(map[string]any{"days": float64(3)})
	if err != nil || v["days"] != "3" {
		t.Fatalf("json number: %v %v", v, err)
	}
	if _, err := ct.Bind(map[string]any{"days": 0}); err == nil {
		t.Error("min not enforced")
	}
	if v, _ := ct.Bind(nil); v["days"] != "7" {
		t.Errorf("default %v", v)
	}
	if _, ok := ct.Command(inventory.OSAndroid, v); ok {
		t.Error("android script")
	}
}

// Values are quoted, never spliced: a quote cannot end the string.
func TestQuoting(t *testing.T) {
	r := &Runbook{Name: "echo", Description: "d", Params: []Param{{Name: "msg"}}, Windows: "$p_msg", Posix: `echo "$p_msg"`}
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	v, _ := r.Bind(map[string]any{"msg": "it's"})
	w, _ := r.Command(inventory.OSWindows, v)
	p, _ := r.Command(inventory.OSLinux, v)
	if !strings.HasPrefix(w, "$p_msg='it''s'\n") || !strings.HasPrefix(p, `p_msg='it'\''s'`+"\n") {
		t.Fatalf("quoting:\n%s\n%s", w, p)
	}
	if _, err := r.Bind(map[string]any{"msg": "a\nb"}); err == nil {
		t.Error("newline accepted")
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "restart-1c.yaml"), []byte("name: restart-1c\ndescription: Restart the 1C server\nwindows: Restart-Service 'srv1cv83'\napprove: true\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "reboot.yaml"), []byte("name: reboot\ndescription: local reboot\nwindows: Restart-Computer\ndangerous: true\n"), 0o600)
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s["restart-1c"] == nil || !s["restart-1c"].Approve || s["reboot"].Description != "local reboot" {
		t.Fatalf("loaded %v", s.Names())
	}
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("name: facts\ndescription: x\nwindows: x\n"), 0o600)
	if _, err := Load(dir); err == nil {
		t.Error("reserved name accepted")
	}
}
