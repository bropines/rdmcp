//go:build !windows

package main

import (
	"fmt"
	"io"
)

// serviceCmd: services are Windows only; on Linux use the systemd unit in
// docs/rdmcp.service.
func serviceCmd(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "rdmcp service is for Windows; on Linux use the systemd unit docs/rdmcp.service")
	return 2
}
