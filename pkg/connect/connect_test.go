package connect

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/testpeer"

	"github.com/bropines/rdmcp/pkg/inventory"
	"github.com/bropines/rdmcp/pkg/report"
)

func setup(t *testing.T, o testpeer.Options) (*testpeer.Server, *config.Store) {
	t.Helper()
	o.Password = "pw"
	srv := testpeer.Start(t, o)
	st, err := config.Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.Update(func(c *config.Config) error {
		c.Servers["test"] = &config.Server{IDServer: srv.IDServer(), Key: srv.Key}
		c.DefaultServer = "test"
		return nil
	})
	return srv, st
}

type fakePanel struct{ tok, origin string }

func (f fakePanel) ClientTokenString(context.Context) (string, error) { return f.tok, nil }
func (f fakePanel) Origin() string                                    { return f.origin }

func TestProfile(t *testing.T) {
	_, st := setup(t, testpeer.Options{})
	c := New(st, "", fakePanel{"jwt", "https://panel.example"}, Options{})
	defer c.Close()
	p, err := c.Profile(context.Background())
	if err != nil || p.Token != "jwt" || p.API != "https://panel.example" || p.User != "rdmcp" {
		t.Fatalf("profile %+v %v", p, err)
	}

	empty, _ := config.Open(filepath.Join(t.TempDir(), "c.json"))
	if _, err := New(empty, "", nil, Options{}).Profile(context.Background()); err == nil {
		t.Fatal("no profile: no error")
	}
}

func TestExec(t *testing.T) {
	srv, st := setup(t, testpeer.Options{Devices: []string{"222", "444"}, OfflineIDs: []string{"333"}})
	c := New(st, "", nil, Options{})
	c.Client.Secrets = rdclient.StaticPassword("pw")
	defer c.Close()
	devs := []inventory.Device{
		{ID: "123456789", Alias: "kassa-1"},
		{ID: "222", Hostname: "srv"},
		{ID: "333", Alias: "away"},
		{ID: "444", Alias: "slow"},
	}
	cmds := []string{"echo hello kassa-1", "code 3", "echo x", "sleep"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seen := make(chan int, len(devs))
	items := c.Exec(ctx, devs, cmds, ExecOptions{Timeout: 3 * time.Second}, func(i int, _ report.Item) { seen <- i })
	if len(seen) != len(devs) {
		t.Errorf("%d callbacks", len(seen))
	}
	want := []string{"ok", "exit_nonzero", "offline", "timeout"}
	for i, it := range items {
		if it.Status != want[i] {
			t.Errorf("%s: %s (%s), want %s", it.ID, it.Status, it.Error, want[i])
		}
	}
	if items[0].Output != "hello kassa-1\n" || items[0].Name != "kassa-1" || len(items[0].Mask) != 2 {
		t.Errorf("item 0 %+v", items[0])
	}
	if items[1].ExitCode == nil || *items[1].ExitCode != 3 {
		t.Errorf("exit code %v", items[1].ExitCode)
	}
	for _, id := range srv.DialedIDs {
		if id == "333" {
			t.Error("offline device dialled")
		}
	}
}

func TestScreenshot(t *testing.T) {
	_, st := setup(t, testpeer.Options{})
	c := New(st, "", nil, Options{})
	c.Client.Secrets = rdclient.StaticPassword("pw")
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	png, err := c.Screenshot(ctx, inventory.Device{ID: "123456789"}, -1)
	if err != nil || len(png) < 8 || string(png[1:4]) != "PNG" {
		t.Fatalf("screenshot %d bytes, %v", len(png), err)
	}

	_, st2 := setup(t, testpeer.Options{ScreenshotError: "no display"})
	c2 := New(st2, "", nil, Options{})
	c2.Client.Secrets = rdclient.StaticPassword("pw")
	defer c2.Close()
	if _, err := c2.Screenshot(ctx, inventory.Device{ID: "123456789"}, 0); err == nil {
		t.Fatal("device error not reported")
	}
}
