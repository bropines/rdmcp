// Package report turns per-device results of a fan-out into something an
// agent can read: a one-line tally, a status table, and the outputs grouped
// into clusters of identical text, so 94 identical answers show once and the
// 6 that differ stand out. Output is cut to a character budget; the full text
// stays available elsewhere (a job resource).
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Item is one device's result.
type Item struct {
	ID        string        `json:"device"`
	Name      string        `json:"name,omitempty"` // alias or hostname
	Status    string        `json:"status"`
	Severity  int           `json:"-"` // rdclient.Status.Severity(): 0 ok … 4 not started
	ExitCode  *int          `json:"exit_code,omitempty"`
	Output    string        `json:"-"`
	Truncated bool          `json:"truncated,omitempty"`
	Error     string        `json:"error,omitempty"`
	Duration  time.Duration `json:"-"`
	// Mask lists strings to hide before clustering (the device's own ID,
	// alias, hostname), so "hello from pc1" and "hello from pc2" cluster.
	Mask []string `json:"-"`
}

// Count is how many devices ended with one status.
type Count struct {
	Status string `json:"status"`
	N      int    `json:"n"`
}

// Cluster is a group of devices that printed the same thing.
type Cluster struct {
	Devices []string `json:"devices"` // names
	Status  string   `json:"status"`  // shared, or "mixed"
	Output  string   `json:"output"`  // one sample, possibly cut
	Cut     bool     `json:"cut,omitempty"`
	// Omitted: the sample did not fit the budget at all.
	Omitted bool   `json:"omitted,omitempty"`
	Hash    string `json:"sha256"`
}

// Report is the aggregated result.
type Report struct {
	Total    int       `json:"total"`
	Counts   []Count   `json:"counts"`
	Rows     []Item    `json:"rows"`
	Clusters []Cluster `json:"clusters"`
	// Failed: names of devices that did not end ok, for a targeted retry.
	Failed []string `json:"failed,omitempty"`
}

// Options sets the budget.
type Options struct {
	// Budget is the total characters of output samples (default 20000).
	Budget int
	// PerCluster caps one sample (default 4000).
	PerCluster int
}

// Build aggregates items.
func Build(items []Item, o Options) *Report {
	if o.Budget <= 0 {
		o.Budget = 20000
	}
	if o.PerCluster <= 0 {
		o.PerCluster = 4000
	}
	r := &Report{Total: len(items), Rows: slices.Clone(items)}
	slices.SortStableFunc(r.Rows, func(a, b Item) int {
		if a.Severity != b.Severity {
			return b.Severity - a.Severity // problems first
		}
		return strings.Compare(name(&a), name(&b))
	})

	counts := map[string]int{}
	sev := map[string]int{}
	for _, it := range items {
		counts[it.Status]++
		sev[it.Status] = it.Severity
		if it.Severity > 0 {
			r.Failed = append(r.Failed, name(&it))
		}
	}
	for st, n := range counts {
		r.Counts = append(r.Counts, Count{st, n})
	}
	slices.SortFunc(r.Counts, func(a, b Count) int {
		if sev[a.Status] != sev[b.Status] {
			return sev[a.Status] - sev[b.Status]
		}
		return strings.Compare(a.Status, b.Status)
	})
	slices.Sort(r.Failed)

	r.Clusters = cluster(items, o)
	return r
}

func name(it *Item) string {
	if it.Name != "" {
		return it.Name
	}
	return it.ID
}

// normalize prepares output for comparison: line ends, trailing spaces,
// and (masked) the device's own names replaced with {device}.
func normalize(it *Item) (masked, plain string) {
	s := strings.ReplaceAll(it.Output, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	s = strings.TrimSpace(strings.Join(lines, "\n"))
	plain = s
	masks := slices.Clone(it.Mask)
	// Longest first, so "pc1-old" is not half-masked by "pc1".
	slices.SortFunc(masks, func(a, b string) int { return len(b) - len(a) })
	for _, m := range masks {
		if len(m) >= 3 {
			s = replaceFold(s, m, "{device}")
		}
	}
	return s, plain
}

func replaceFold(s, old, repl string) string {
	lo, lold := strings.ToLower(s), strings.ToLower(old)
	if !strings.Contains(lo, lold) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(lo, lold)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(repl)
		s, lo = s[i+len(old):], lo[i+len(old):]
	}
}

func cluster(items []Item, o Options) []Cluster {
	type group struct {
		c      Cluster
		sample string
		plain  string // the first device's output, its names not masked
		sev    int
	}
	byHash := map[string]*group{}
	var order []*group
	for i := range items {
		it := &items[i]
		text, plain := normalize(it)
		if text == "" && it.Error != "" {
			text = "error: " + it.Error
			plain = text
		}
		if text == "" {
			continue // nothing printed, nothing to show; the table has the status
		}
		sum := sha256.Sum256([]byte(text))
		h := hex.EncodeToString(sum[:])
		g, ok := byHash[h]
		if !ok {
			g = &group{c: Cluster{Status: it.Status, Hash: h}, sample: text, plain: plain, sev: it.Severity}
			byHash[h] = g
			order = append(order, g)
		}
		g.c.Devices = append(g.c.Devices, name(it))
		if g.c.Status != it.Status {
			g.c.Status = "mixed"
		}
		g.sev = max(g.sev, it.Severity)
	}
	// Biggest cluster first (the "normal" answer), then the outliers.
	slices.SortStableFunc(order, func(a, b *group) int { return len(b.c.Devices) - len(a.c.Devices) })

	left := o.Budget
	out := make([]Cluster, 0, len(order))
	for _, g := range order {
		slices.Sort(g.c.Devices)
		if len(g.c.Devices) == 1 {
			// Nothing shared to template: show what the device printed.
			g.sample = g.plain
		}
		if left > 0 {
			s, cut := cutMiddle(g.sample, min(o.PerCluster, left))
			g.c.Output, g.c.Cut = s, cut
			left -= len(s)
		}
		g.c.Omitted = g.c.Output == ""
		out = append(out, g.c)
	}
	return out
}

// cutMiddle keeps the start and end of s within n bytes, on rune boundaries.
func cutMiddle(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	const mark = "\n[… %d bytes left out …]\n"
	keep := n - len(mark) - 8
	if keep < 40 {
		return "", true
	}
	head, tail := keep*2/3, keep/3
	for head > 0 && !runeStart(s[head]) {
		head--
	}
	t := len(s) - tail
	for t < len(s) && !runeStart(s[t]) {
		t++
	}
	return s[:head] + fmt.Sprintf(mark, t-head) + s[t:], true
}

func runeStart(b byte) bool { return b&0xC0 != 0x80 }

// Tally is the one-line summary: "47 ok · 2 exit_nonzero · 3 offline".
func (r *Report) Tally() string {
	parts := make([]string, len(r.Counts))
	for i, c := range r.Counts {
		parts[i] = fmt.Sprintf("%d %s", c.N, c.Status)
	}
	return fmt.Sprintf("%d devices: %s", r.Total, strings.Join(parts, " · "))
}

// Text renders the report as compact Markdown for the agent.
func (r *Report) Text() string {
	var b strings.Builder
	b.WriteString(r.Tally())
	b.WriteString("\n\n| device | status | exit | time | note |\n|---|---|---|---|---|\n")
	for _, it := range r.Rows {
		exit := ""
		if it.ExitCode != nil {
			exit = fmt.Sprint(*it.ExitCode)
		}
		note := it.Error
		if it.Truncated {
			note = strings.TrimSpace(note + " output truncated")
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cell(name(&it)), it.Status, exit,
			it.Duration.Round(100*time.Millisecond), cell(note))
	}
	for i, c := range r.Clusters {
		fmt.Fprintf(&b, "\n### Output %d of %d: %d device(s), %s\n%s\n", i+1, len(r.Clusters), len(c.Devices),
			c.Status, strings.Join(c.Devices, ", "))
		switch {
		case c.Omitted:
			b.WriteString("(not shown: the output budget ran out; read it from the job resource)\n")
		default:
			b.WriteString("```\n" + strings.ReplaceAll(c.Output, "```", "`​``") + "\n```\n")
		}
	}
	return b.String()
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}
