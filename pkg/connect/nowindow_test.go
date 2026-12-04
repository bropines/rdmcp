package connect

import (
	"testing"

	"github.com/bropines/rdcli/pkg/fleet"
	"github.com/bropines/rdcli/pkg/rdclient"

	"github.com/bropines/rdmcp/pkg/inventory"
)

func TestNoWindowStatus(t *testing.T) {
	it := toItem(inventory.Device{ID: "100"}, fleet.Result{ID: "100", Status: rdclient.StatusDenied,
		Err: "the server refused the connection: " + NoWindowReason})
	if it.Status != StatusNoWindow {
		t.Fatalf("status %q", it.Status)
	}
	if it := toItem(inventory.Device{ID: "100"}, fleet.Result{ID: "100", Status: rdclient.StatusDenied, Err: "No access rule allows this connection"}); it.Status != "denied" {
		t.Fatalf("other refusal: %q", it.Status)
	}
}
