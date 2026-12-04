package policy

import (
	"fmt"
	"strings"
	"time"
)

// Window is a weekly maintenance window: some weekdays, a start and an end
// time of day. An end before the start runs past midnight, into the next
// day ("Fri 20:00-07:00" covers Saturday morning).
type Window struct {
	Days       [7]bool // by time.Weekday
	Start, End int     // minutes after midnight
}

// Windows is a set of windows; the zero value means "always".
type Windows struct {
	List []Window
	Loc  *time.Location
	Text string // as written, for messages
}

var dayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
	"вс": time.Sunday, "пн": time.Monday, "вт": time.Tuesday, "ср": time.Wednesday,
	"чт": time.Thursday, "пт": time.Friday, "сб": time.Saturday,
}

// ParseWindows reads "Mon-Fri 20:00-07:00; Sat,Sun 00:00-24:00". Days are
// English or Russian short names, ranges with "-", lists with ","; "*" is
// every day, and the days may be left out for every day.
func ParseWindows(s string, loc *time.Location) (Windows, error) {
	w := Windows{Loc: loc, Text: strings.TrimSpace(s)}
	if w.Loc == nil {
		w.Loc = time.Local
	}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		f := strings.Fields(part)
		var win Window
		var times string
		switch len(f) {
		case 1:
			times = f[0]
			win.Days = [7]bool{true, true, true, true, true, true, true}
		case 2:
			d, err := parseDays(f[0])
			if err != nil {
				return Windows{}, fmt.Errorf("window %q: %v", part, err)
			}
			win.Days, times = d, f[1]
		default:
			return Windows{}, fmt.Errorf("window %q: want \"DAYS HH:MM-HH:MM\"", part)
		}
		a, b, ok := strings.Cut(times, "-")
		if !ok {
			return Windows{}, fmt.Errorf("window %q: want HH:MM-HH:MM", part)
		}
		var err error
		if win.Start, err = parseClock(a); err != nil {
			return Windows{}, fmt.Errorf("window %q: %v", part, err)
		}
		if win.End, err = parseClock(b); err != nil {
			return Windows{}, fmt.Errorf("window %q: %v", part, err)
		}
		if win.Start == win.End {
			return Windows{}, fmt.Errorf("window %q: empty", part)
		}
		w.List = append(w.List, win)
	}
	if len(w.List) == 0 {
		return Windows{}, fmt.Errorf("window %q: nothing to parse", s)
	}
	return w, nil
}

func parseDays(s string) ([7]bool, error) {
	var d [7]bool
	if s == "*" {
		return [7]bool{true, true, true, true, true, true, true}, nil
	}
	for _, item := range strings.Split(strings.ToLower(s), ",") {
		a, b, isRange := strings.Cut(item, "-")
		from, ok := dayNames[a]
		if !ok {
			return d, fmt.Errorf("unknown day %q", a)
		}
		to := from
		if isRange {
			if to, ok = dayNames[b]; !ok {
				return d, fmt.Errorf("unknown day %q", b)
			}
		}
		for i := from; ; i = (i + 1) % 7 {
			d[i] = true
			if i == to {
				break
			}
		}
	}
	return d, nil
}

func parseClock(s string) (int, error) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || h < 0 || h > 24 || m < 0 || m > 59 || h == 24 && m != 0 {
		return 0, fmt.Errorf("time %q: want HH:MM", s)
	}
	return h*60 + m, nil
}

// Set reports whether any window is configured.
func (w Windows) Set() bool { return len(w.List) > 0 }

// Open reports whether t falls in a window (always true when none is set).
func (w Windows) Open(t time.Time) bool {
	if !w.Set() {
		return true
	}
	t = t.In(w.Loc)
	min := t.Hour()*60 + t.Minute()
	day := t.Weekday()
	prev := (day + 6) % 7
	for _, win := range w.List {
		if win.Start < win.End {
			if win.Days[day] && min >= win.Start && min < win.End {
				return true
			}
			continue
		}
		// Past midnight: the evening part on its own day, the morning part
		// on the next.
		if win.Days[day] && min >= win.Start || win.Days[prev] && min < win.End {
			return true
		}
	}
	return false
}
