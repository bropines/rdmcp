package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/bropines/rdmcp/pkg/server"
)

// watchCmd runs the watch once (--once) or every interval until stopped.
func watchCmd(ctx context.Context, a *app, once bool, every time.Duration, log *slog.Logger, stdout, stderr io.Writer) int {
	w := server.Watch{Targets: a.cfg.Watch.Targets, Dir: a.cfg.WatchDir(), Webhook: a.cfg.Watch.Webhook}
	for _, c := range a.cfg.Watch.Checks {
		w.Checks = append(w.Checks, server.WatchCheck{Name: c.Name, Selector: c.Selector})
	}
	if every <= 0 {
		every = a.cfg.Watch.Every.D(6 * time.Hour)
	}
	for {
		rep, err := a.srv.RunWatch(ctx, w)
		switch {
		case err != nil && rep == nil:
			fmt.Fprintln(stderr, "rdmcp watch:", err)
			if once {
				return 1
			}
		default:
			if err != nil {
				log.Warn("watch", "err", err)
			}
			if once {
				fmt.Fprint(stdout, rep.Markdown())
				fmt.Fprintf(stdout, "\nreport: %s\n", w.Dir)
				if err != nil {
					return 1
				}
				return 0
			}
			log.Info("watch done", "devices", rep.Devices, "probed", rep.Probed, "checks_matched", rep.Matched())
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(every):
		}
	}
}
