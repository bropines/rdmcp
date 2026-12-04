//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	rdconfig "github.com/bropines/rdcli/pkg/config"

	"github.com/bropines/rdmcp/pkg/config"
)

const serviceName = "rdmcp"

// serviceCmd installs, removes and runs rdmcp as a Windows service serving
// MCP over HTTP. Opt in only: nothing installs a service unless asked.
func serviceCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: rdmcp service install --http ADDR [--config FILE] | uninstall | status")
		return 2
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("rdmcp service "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "config file (default $RDMCP_CONFIG or <user config dir>/rdmcp/rdmcp.yaml)")
	addr := fs.String("http", "", "address to serve MCP over HTTP on, e.g. 127.0.0.1:8765")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	var err error
	switch sub {
	case "install":
		err = serviceInstall(*cfgPath, *addr, stdout)
	case "uninstall":
		err = serviceUninstall(stdout)
	case "status":
		err = serviceStatus(stdout)
	case "run":
		err = serviceRun(*cfgPath, *addr)
	default:
		fmt.Fprintf(stderr, "rdmcp service: unknown command %q\n", sub)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp service:", err)
		return 1
	}
	return 0
}

func serviceInstall(cfgPath, addr string, stdout io.Writer) error {
	if addr == "" {
		return errors.New("--http ADDR is required (the service serves MCP over HTTP)")
	}
	if cfgPath == "" {
		p, err := config.DefaultPath()
		if err != nil {
			return err
		}
		cfgPath = p
	}
	cfgPath, err := filepath.Abs(cfgPath)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	// The service runs as LocalSystem, whose profile is not the installing
	// user's: pin the rdcli config it must read.
	rdPath := cfg.RDCli.Config
	if rdPath == "" {
		if rdPath, err = rdconfig.Path(); err != nil {
			return err
		}
	} else {
		rdPath = cfg.Path(rdPath)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot reach the service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return errors.New("the rdmcp service is already installed; rdmcp service uninstall first")
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "RdMCP",
		Description: "MCP server for a RustDesk fleet (HTTP at " + addr + "/mcp)",
		StartType:   mgr.StartAutomatic,
	}, "service", "run", "--config", cfgPath, "--http", addr)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 24*60*60)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+serviceName, registry.SET_VALUE)
	if err == nil {
		err = k.SetStringsValue("Environment", []string{"RDCLI_CONFIG=" + rdPath})
		k.Close()
	}
	if err != nil {
		s.Delete()
		return fmt.Errorf("set the service environment: %w", err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but did not start: %w (see %s)", err, serviceLog(cfgPath))
	}
	fmt.Fprintf(stdout, "service %q installed and started: http://%s/mcp\nconfig %s, rdcli config %s, log %s\nremove it with: rdmcp service uninstall\n",
		serviceName, addr, cfgPath, rdPath, serviceLog(cfgPath))
	return nil
}

func serviceUninstall(stdout io.Writer) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot reach the service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errors.New("the rdmcp service is not installed")
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		for i := 0; i < 30 && st.State != svc.Stopped; i++ {
			time.Sleep(500 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	}
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "service rdmcp stopped and removed (config, journal and tokens are kept)")
	return nil
}

func serviceStatus(stdout io.Writer) error {
	// Query rights only: status works without administrator rights.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		fmt.Fprintln(stdout, "not installed")
		return nil
	}
	s := &mgr.Service{Name: serviceName, Handle: h}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	c, _ := s.Config()
	names := map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping",
		svc.Running: "running", svc.Paused: "paused"}
	fmt.Fprintf(stdout, "%s: %s\n", serviceName, names[st.State])
	if c.BinaryPathName != "" {
		fmt.Fprintf(stdout, "command: %s\n", c.BinaryPathName)
	}
	return nil
}

func serviceLog(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "rdmcp-service.log")
}

// maxServiceLog: the log is started over when it grows past this at start.
const maxServiceLog = 10 << 20

func serviceRun(cfgPath, addr string) error {
	if cfgPath == "" || addr == "" {
		return errors.New("service run needs --config and --http (set by service install)")
	}
	path := serviceLog(cfgPath)
	if st, err := os.Stat(path); err == nil && st.Size() > maxServiceLog {
		os.Rename(path, path+".old")
	}
	lf, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	return svc.Run(serviceName, &service{cfgPath: cfgPath, addr: addr, out: lf})
}

type service struct {
	cfgPath, addr string
	out           io.Writer
}

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	log := slog.New(slog.NewTextHandler(s.out, &slog.HandlerOptions{Level: slog.LevelInfo}))
	a, err := build(s.cfgPath, log)
	if err != nil {
		log.Error("start", "err", err)
		return true, 1
	}
	defer a.close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- serveHTTP(ctx, a, s.addr, log, s.out) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-done:
			cancel()
			return true, uint32(code)
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
