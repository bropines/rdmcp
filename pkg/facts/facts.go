// Package facts collects and keeps facts about devices: disk and memory
// free, uptime, OS version, the signed-in user. A built-in probe prints
// key=value lines between markers; the facts back the fact: selector key
// and are kept in a JSON file between runs.
//
// The probes only read: they change nothing on the device.
package facts

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/bropines/rdmcp/pkg/inventory"
)

const (
	begin = "RDMCP-FACTS-BEGIN"
	end   = "RDMCP-FACTS-END"
)

// windowsProbe runs in PowerShell. It is sent as -EncodedCommand, so it
// works from cmd and PowerShell alike and the console's echo of the typed
// line holds no marker.
const windowsProbe = `$ErrorActionPreference='SilentlyContinue'
$o=Get-CimInstance Win32_OperatingSystem
$c=Get-CimInstance Win32_ComputerSystem
$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'"
'` + begin + `'
"os_version=$($o.Caption) $($o.Version)"
"uptime_hours=$([int]((Get-Date)-$o.LastBootUpTime).TotalHours)"
if($d.Size){"disk_free_pct=$([int]($d.FreeSpace*100/$d.Size))";"disk_free_gb=$([int]($d.FreeSpace/1GB))"}
"mem_total_gb=$([math]::Round($c.TotalPhysicalMemory/1GB,1))"
if($o.TotalVisibleMemorySize){"mem_free_pct=$([int]($o.FreePhysicalMemory*100/$o.TotalVisibleMemorySize))"}
"cpu_cores=$($c.NumberOfLogicalProcessors)"
"user=$($c.UserName)"
"pending_reboot=$(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')"
'` + end + `'`

// posixProbe runs in sh on Linux and macOS.
const posixProbe = `echo ` + begin + `
if [ "$(uname)" = Darwin ]; then
  echo "os_version=macOS $(sw_vers -productVersion 2>/dev/null)"
  b=$(sysctl -n kern.boottime 2>/dev/null | sed 's/.*sec = \([0-9]*\).*/\1/')
  [ -n "$b" ] && echo "uptime_hours=$(( ($(date +%s) - b) / 3600 ))"
  m=$(sysctl -n hw.memsize 2>/dev/null); [ -n "$m" ] && awk -v m="$m" 'BEGIN{printf "mem_total_gb=%.1f\n", m/1073741824}'
else
  [ -r /etc/os-release ] && . /etc/os-release && echo "os_version=$PRETTY_NAME"
  awk '{printf "uptime_hours=%d\n", $1/3600}' /proc/uptime 2>/dev/null
  awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{if(t){printf "mem_total_gb=%.1f\nmem_free_pct=%d\n", t/1048576, a*100/t}}' /proc/meminfo 2>/dev/null
  if [ -f /var/run/reboot-required ]; then echo pending_reboot=true; else echo pending_reboot=false; fi
fi
echo "kernel=$(uname -r)"
df -Pk / 2>/dev/null | awk 'NR==2{u=$5; sub("%","",u); print "disk_free_pct=" 100-u; printf "disk_free_gb=%d\n", $4/1048576}'
echo "cpu_cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null)"
echo "user=$(who 2>/dev/null | awk 'NR==1{print $1}')"
echo ` + end

// Command is the probe for an OS family; false when the OS has none
// (Android and iOS have no terminal).
func Command(osFamily string) (string, bool) {
	switch osFamily {
	case inventory.OSWindows:
		return "powershell -NoProfile -NonInteractive -EncodedCommand " + encodePS(windowsProbe), true
	case inventory.OSLinux, inventory.OSMacOS:
		return posixProbe, true
	}
	return "", false
}

// encodePS encodes a script for -EncodedCommand (UTF-16LE, base64).
func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(b[2*i:], r)
	}
	return base64.StdEncoding.EncodeToString(b)
}

var line = regexp.MustCompile(`^([a-z][a-z0-9_]*)=(.*)$`)

// Parse reads the facts between the last pair of markers in a probe's
// output. Empty values are dropped; True/False become true/false.
func Parse(out string) map[string]string {
	out = strings.ReplaceAll(out, "\r", "")
	j := strings.LastIndex(out, "\n"+end)
	if j < 0 {
		return nil
	}
	i := strings.LastIndex(out[:j], begin+"\n")
	if i < 0 || (i > 0 && out[i-1] != '\n') {
		return nil
	}
	m := map[string]string{}
	for _, l := range strings.Split(out[i+len(begin)+1:j], "\n") {
		g := line.FindStringSubmatch(strings.TrimSpace(l))
		if g == nil {
			continue
		}
		v := strings.TrimSpace(g[2])
		switch v {
		case "":
			continue
		case "True", "False":
			v = strings.ToLower(v)
		}
		m[g[1]] = v
	}
	return m
}

// Entry is one device's facts.
type Entry struct {
	Facts map[string]string `json:"facts"`
	At    time.Time         `json:"collected_at"`
}

// Store keeps facts by device ID, in a file when it has a path.
type Store struct {
	path string
	mu   sync.Mutex
	m    map[string]Entry
}

// Open loads the store at path ("" keeps facts in memory only); a
// missing file is an empty store.
func Open(path string) (*Store, error) {
	s := &Store{path: path, m: map[string]Entry{}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, &s.m); err != nil {
		return nil, err
	}
	if s.m == nil {
		s.m = map[string]Entry{}
	}
	return s, nil
}

// Get returns a device's facts (nil: none); it backs targets.Resolver.Facts.
func (s *Store) Get(id string) map[string]string {
	e, _ := s.Entry(id)
	return e.Facts
}

// Entry returns a device's facts with the time they were collected.
func (s *Store) Entry(id string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[id]
	return e, ok
}

// Put records facts for devices and saves the file.
func (s *Store) Put(at time.Time, byID map[string]map[string]string) error {
	if len(byID) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, f := range byID {
		s.m[id] = Entry{Facts: f, At: at.UTC()}
	}
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.m, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
