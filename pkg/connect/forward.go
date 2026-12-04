package connect

import (
	"context"
	"fmt"
	"net"

	"github.com/bropines/rdcli/pkg/forward"
	"github.com/bropines/rdcli/pkg/peer"
	"github.com/bropines/rdcli/pkg/rdclient"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// Forward listens on bind (a loopback address; port 0 picks one) and
// tunnels every connection to host:port as seen from the device, until ctx
// ends. It returns the listening address, and legacy when the device has no
// multiplexing (RustDesk before 1.5: traffic after the login is not
// encrypted).
func (c *Connector) Forward(ctx context.Context, d inventory.Device, host string, port int32, bind string) (net.Addr, bool, error) {
	ts, err := c.Targets(ctx, []inventory.Device{d})
	if err != nil {
		return nil, false, err
	}
	t := ts[0]
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return nil, false, err
	}
	m := &forward.Mapping{
		Target: forward.Target{Host: host, Port: port},
		Dial: func(ctx context.Context, tg forward.Target, mux bool) (*peer.Session, error) {
			return c.Client.Dial(ctx, t, rdclient.PortForward(tg, mux))
		},
		Logf: func(format string, a ...any) {
			if c.Client.Logger != nil {
				c.Client.Logger.Info(fmt.Sprintf(format, a...), "device", d.ID)
			}
		},
	}
	// Check the device takes it before handing out the address.
	legacy, err := m.Prepare(ctx)
	if err != nil {
		ln.Close()
		return nil, false, err
	}
	go func() {
		m.ServeListener(ctx, ln)
		m.Close()
	}()
	return ln.Addr(), legacy, nil
}
