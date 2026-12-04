package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bropines/rdmcp/pkg/config"
	"github.com/bropines/rdmcp/pkg/httpauth"
)

// serveHTTP runs the MCP server over streamable HTTP at addr. Every request
// needs a token from the tokens file (rdmcp token add NAME).
func serveHTTP(ctx context.Context, a *app, addr string, log *slog.Logger, stderr io.Writer) int {
	toks, err := httpauth.Open(a.cfg.TokensPath())
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	if toks.Len() == 0 {
		fmt.Fprintf(stderr, "rdmcp: no HTTP tokens in %s; make one with: rdmcp token add NAME\n", a.cfg.TokensPath())
		return 1
	}
	srv := a.srv.MCP()
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{Logger: log})
	mux := http.NewServeMux()
	mux.Handle("/mcp", toks.Middleware()(h))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	hs := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	tls := a.cfg.HTTP.TLSCert != "" && a.cfg.HTTP.TLSKey != ""
	if !tls && !loopback(ln.Addr()) {
		log.Warn("serving plain HTTP on a non-loopback address: tokens travel unencrypted; set http.tls_cert/tls_key or put a TLS proxy in front")
	}
	scheme := "http"
	if tls {
		scheme = "https"
	}
	log.Info("rdmcp serving MCP over HTTP", "url", scheme+"://"+ln.Addr().String()+"/mcp", "tokens", toks.Len())
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	if tls {
		err = hs.ServeTLS(ln, a.cfg.Path(a.cfg.HTTP.TLSCert), a.cfg.Path(a.cfg.HTTP.TLSKey))
	} else {
		err = hs.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	return 0
}

func loopback(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	return ok && ta.IP.IsLoopback()
}

// tokenCmd manages the HTTP mode's tokens: add NAME, remove NAME.
func tokenCmd(args []string, stdout, stderr io.Writer) int {
	cfgPath := ""
	var rest []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--config" && i+1 < len(args):
			cfgPath = args[i+1]
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	if len(rest) != 2 || (rest[0] != "add" && rest[0] != "remove") {
		fmt.Fprintln(stderr, "usage: rdmcp token add|remove NAME [--config FILE]")
		return 2
	}
	if cfgPath == "" {
		var err error
		if cfgPath, err = config.DefaultPath(); err != nil {
			fmt.Fprintln(stderr, "rdmcp:", err)
			return 1
		}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	toks, err := httpauth.Open(cfg.TokensPath())
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	if rest[0] == "remove" {
		if err := toks.Remove(rest[1]); err != nil {
			fmt.Fprintln(stderr, "rdmcp:", err)
			return 1
		}
		fmt.Fprintf(stdout, "token %q removed\n", rest[1])
		return 0
	}
	tok, err := toks.Add(rest[1])
	if err != nil {
		fmt.Fprintln(stderr, "rdmcp:", err)
		return 1
	}
	fmt.Fprintf(stdout, "token for %q (shown once; only its hash is kept in %s):\n%s\n", rest[1], cfg.TokensPath(), tok)
	return 0
}
