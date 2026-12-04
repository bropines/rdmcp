package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bropines/rdcli/pkg/config"
	"github.com/bropines/rdcli/pkg/rdclient"
	"github.com/bropines/rdcli/pkg/testpeer"

	"github.com/bropines/rdmcp/pkg/connect"
	"github.com/bropines/rdmcp/pkg/policy"
)

func TestForwardEndToEnd(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "printer ok") }))
	defer web.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(web.URL, "http://"))

	peer := testpeer.Start(t, testpeer.Options{PeerID: "100", Password: "pw", Mux: true})
	store := config.OpenMemory(&config.Config{
		Servers:       map[string]*config.Server{"test": {IDServer: peer.IDServer(), Key: peer.Key}},
		DefaultServer: "test",
	})
	conn := connect.New(store, "", nil, connect.Options{})
	conn.Client.Secrets = rdclient.StaticPassword("pw")
	t.Cleanup(func() { conn.Close() })

	var srv *Server
	cs, _ := dialWith(t, func(s *Server) {
		s.Exec = conn
		g, _ := policy.ParseGrants("forward")
		s.Policy.Rules[0].Grants = g
		srv = s
	}, nil)
	t.Cleanup(func() { srv.CloseForwardings() })

	_, out := call(t, cs, "device_forward_open", map[string]any{"device": "kassa-1", "remote_port": atoi(port)})
	local, _ := out["local"].(string)
	if local == "" || out["unencrypted"] == true {
		t.Fatalf("open: %v", out)
	}
	resp, err := http.Get("http://" + local)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "printer ok" {
		t.Fatalf("through the tunnel: %q", b)
	}
	txt, _ := call(t, cs, "device_forward_list", map[string]any{})
	if !strings.Contains(txt, local) {
		t.Fatalf("list:\n%s", txt)
	}
	call(t, cs, "device_forward_close", map[string]any{"id": out["id"]})
	if txt, _ := call(t, cs, "device_forward_list", map[string]any{}); !strings.Contains(txt, "no open") {
		t.Fatalf("after close:\n%s", txt)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
