// Package polite keeps the agent from acting on a device a person is using.
//
// Polite mode wraps a command in a check of how long the device's input
// (keyboard, mouse) has been idle. When a person touched it within the
// threshold, the wrapper prints a marker instead of running the command:
// the check and the command share one connection, so there is no window
// between them.
//
// Idle time comes from GetLastInputInfo on Windows (the RustDesk terminal
// runs in the signed-in user's session) and from IOHIDSystem on macOS. Linux
// has no reliable source without a desktop helper: the command runs and the
// result says the idle time is unknown.
package polite

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bropines/rdmcp/pkg/inventory"
)

// Status is the result status of a device skipped because it is in use.
const Status = "busy"

const marker = "RDMCP-BUSY"

// The marker is joined at run time so that a console echo of the typed
// command never holds it.
const windowsWrap = `$rdmcpIdle=$null
try{Add-Type -Name RdmcpIdle -Namespace Rdmcp -MemberDefinition '[StructLayout(LayoutKind.Sequential)] public struct L {public uint s; public uint t;} [DllImport("user32.dll")] public static extern bool GetLastInputInfo(ref L l);' -ErrorAction Stop
$rdmcpL=New-Object Rdmcp.RdmcpIdle+L;$rdmcpL.s=8
if([Rdmcp.RdmcpIdle]::GetLastInputInfo([ref]$rdmcpL)){$rdmcpIdle=[int](([Environment]::TickCount64 - $rdmcpL.t) %% 4294967296 / 1000)}}catch{}
if($rdmcpIdle -ne $null -and $rdmcpIdle -lt %d){'RDMCP-'+'BUSY idle_s='+$rdmcpIdle}else{
%s
}`

const macWrap = `rdmcp_idle=$(ioreg -c IOHIDSystem 2>/dev/null | awk '/HIDIdleTime/ {print int($NF/1000000000); exit}')
if [ -n "$rdmcp_idle" ] && [ "$rdmcp_idle" -lt %d ]; then echo "RDMCP-""BUSY idle_s=$rdmcp_idle"; else
%s
fi`

// Wrap returns cmd guarded by an idle check: it runs only when the device's
// input has been idle for at least idle. ok=false: the OS has no idle
// source and cmd is returned as is.
func Wrap(osFamily, cmd string, idle time.Duration) (string, bool) {
	secs := int(idle / time.Second)
	switch osFamily {
	case inventory.OSWindows:
		return fmt.Sprintf(windowsWrap, secs, cmd), true
	case inventory.OSMacOS:
		return fmt.Sprintf(macWrap, secs, cmd), true
	}
	return cmd, false
}

var busy = regexp.MustCompile(`(?m)^` + marker + ` idle_s=(\d+)\s*$`)

// Busy reports whether a wrapped command's output says the device was in
// use, and how many seconds ago a person touched it.
func Busy(output string) (idleSeconds int, ok bool) {
	out := strings.TrimSpace(strings.ReplaceAll(output, "\r", ""))
	m := busy.FindStringSubmatch(out)
	if m == nil || strings.TrimSpace(busy.ReplaceAllString(out, "")) != "" {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n, true
}
