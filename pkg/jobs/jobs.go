// Package jobs runs fan-outs in the background. A tool call starts a job and
// waits a short while; a job that finishes in time answers the call directly,
// a longer one is followed with status, results and cancel calls. Finished
// jobs are kept for a while so their full outputs can be read.
package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/bropines/rdmcp/pkg/report"
)

// State of a job.
type State string

const (
	Running   State = "running"
	Done      State = "done"
	Cancelled State = "cancelled" // cancelled by a call or a shutdown
)

// RunFunc does the work: it must report each device through onResult as it
// finishes (from any goroutine) and return every device's result, in the
// order of Spec.Devices, when done or when ctx ends.
type RunFunc func(ctx context.Context, onResult func(i int, it report.Item)) []report.Item

// Spec describes a job.
type Spec struct {
	Tool     string
	Summary  string   // what it does, for listings ("exec: ipconfig /all")
	Selector string   // canonical selector
	Snapshot string   // snapshot id, if any
	Devices  []string // device IDs, in run order
	Names    []string // display names, same order (optional)
}

// Job is one fan-out.
type Job struct {
	ID   string
	Spec Spec

	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.Mutex
	state     State
	started   time.Time
	finished  time.Time
	items     []report.Item
	finishedN int
}

// Progress is a job's state at a moment.
type Progress struct {
	ID       string     `json:"job_id"`
	Tool     string     `json:"tool"`
	Summary  string     `json:"summary,omitempty"`
	State    State      `json:"state"`
	Total    int        `json:"total"`
	Finished int        `json:"finished"`
	Started  time.Time  `json:"started_at"`
	Ended    *time.Time `json:"ended_at,omitempty"`
}

// Progress reports the job's state.
func (j *Job) Progress() Progress {
	j.mu.Lock()
	defer j.mu.Unlock()
	p := Progress{ID: j.ID, Tool: j.Spec.Tool, Summary: j.Spec.Summary, State: j.state,
		Total: len(j.Spec.Devices), Finished: j.finishedN, Started: j.started}
	if !j.finished.IsZero() {
		t := j.finished
		p.Ended = &t
	}
	return p
}

// Items returns a copy of the results so far. Devices not finished yet
// show status "running" (or "not_started" once the job ended).
func (j *Job) Items() []report.Item {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.items)
}

// Item returns one device's result, with its full output.
func (j *Job) Item(device string) (report.Item, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, it := range j.items {
		if it.ID == device || it.Name == device {
			return it, true
		}
	}
	return report.Item{}, false
}

// Wait blocks until the job ends or d passes; it reports whether it ended.
func (j *Job) Wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-j.done:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

// Cancel stops the job; devices not started stay not_started.
func (j *Job) Cancel() { j.cancel() }

// Manager owns the jobs of one RdMCP process.
type Manager struct {
	// Keep is how long finished jobs are kept (default 2 hours).
	Keep time.Duration
	// MaxRunning bounds concurrent jobs (default 4); see ErrBusy.
	MaxRunning int
	Now        func() time.Time

	mu   sync.Mutex
	jobs map[string]*Job
	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup
	once sync.Once
}

// ErrBusy: too many jobs are running; wait for one or cancel one.
var ErrBusy = errors.New("jobs: too many jobs running; wait for one to finish or cancel one")

// ErrUnknown: no such job (or it was dropped after Keep).
var ErrUnknown = errors.New("jobs: unknown job")

// ErrClosed: the manager was shut down.
var ErrClosed = errors.New("jobs: shut down")

func (m *Manager) init() {
	m.once.Do(func() {
		m.jobs = map[string]*Job{}
		m.ctx, m.stop = context.WithCancel(context.Background())
	})
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Start launches run in the background. The job's context is the
// manager's, not the caller's: a job outlives the tool call that started it.
func (m *Manager) Start(spec Spec, run RunFunc) (*Job, error) {
	m.init()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return nil, ErrClosed
	}
	m.gcLocked()
	maxRun := m.MaxRunning
	if maxRun <= 0 {
		maxRun = 4
	}
	running := 0
	for _, j := range m.jobs {
		if j.Progress().State == Running {
			running++
		}
	}
	if running >= maxRun {
		return nil, ErrBusy
	}

	ctx, cancel := context.WithCancel(m.ctx)
	var b [6]byte
	rand.Read(b[:])
	j := &Job{ID: "j-" + hex.EncodeToString(b[:]), Spec: spec, cancel: cancel, done: make(chan struct{}),
		state: Running, started: m.now()}
	j.items = make([]report.Item, len(spec.Devices))
	for i, id := range spec.Devices {
		j.items[i] = report.Item{ID: id, Status: "running", Severity: 4}
		if i < len(spec.Names) {
			j.items[i].Name = spec.Names[i]
		}
	}
	m.jobs[j.ID] = j

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer close(j.done)
		defer cancel()
		final := run(ctx, func(i int, it report.Item) {
			j.mu.Lock()
			defer j.mu.Unlock()
			if i >= 0 && i < len(j.items) {
				if j.items[i].Status == "running" {
					j.finishedN++
				}
				j.items[i] = it
			}
		})
		j.mu.Lock()
		defer j.mu.Unlock()
		for i := range j.items {
			if i < len(final) && final[i].Status != "" {
				j.items[i] = final[i]
			} else if j.items[i].Status == "running" {
				j.items[i].Status = "not_started"
			}
		}
		j.finishedN = len(j.items)
		j.finished = m.now()
		j.state = Done
		if ctx.Err() != nil {
			j.state = Cancelled
		}
	}()
	return j, nil
}

// Get returns a job.
func (m *Manager) Get(id string) (*Job, error) {
	m.init()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gcLocked()
	j, ok := m.jobs[id]
	if !ok {
		return nil, ErrUnknown
	}
	return j, nil
}

// List returns every kept job, newest first.
func (m *Manager) List() []Progress {
	m.init()
	m.mu.Lock()
	m.gcLocked()
	out := make([]Progress, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, j.Progress())
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b Progress) int { return b.Started.Compare(a.Started) })
	return out
}

// CancelAll cancels every running job (the kill switch); it returns how many.
func (m *Manager) CancelAll() int {
	m.init()
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, j := range m.jobs {
		if j.Progress().State == Running {
			j.cancel()
			n++
		}
	}
	return n
}

// Shutdown cancels all jobs, refuses new ones and waits for them to end.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.init()
	m.stop()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) gcLocked() {
	keep := m.Keep
	if keep <= 0 {
		keep = 2 * time.Hour
	}
	now := m.now()
	for id, j := range m.jobs {
		p := j.Progress()
		if p.Ended != nil && now.Sub(*p.Ended) > keep {
			delete(m.jobs, id)
		}
	}
}
