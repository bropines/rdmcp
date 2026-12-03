package jobs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bropines/rdmcp/pkg/report"
)

// fakeRun finishes device i after delay(i); blocks forever on delay < 0
// until ctx ends.
func fakeRun(n int, delay func(i int) time.Duration) RunFunc {
	return func(ctx context.Context, on func(int, report.Item)) []report.Item {
		out := make([]report.Item, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				d := delay(i)
				if d < 0 {
					<-ctx.Done()
					out[i] = report.Item{ID: fmt.Sprint(i), Status: "cancelled", Severity: 4}
					return
				}
				select {
				case <-time.After(d):
					out[i] = report.Item{ID: fmt.Sprint(i), Status: "ok", Output: "hi"}
				case <-ctx.Done():
					out[i] = report.Item{ID: fmt.Sprint(i), Status: "cancelled", Severity: 4}
				}
				on(i, out[i])
			})
		}
		wg.Wait()
		return out
	}
}

func spec(n int) Spec {
	s := Spec{Tool: "fleet_exec"}
	for i := range n {
		s.Devices = append(s.Devices, fmt.Sprint(i))
	}
	return s
}

func TestFastJob(t *testing.T) {
	m := &Manager{}
	j, err := m.Start(spec(3), fakeRun(3, func(int) time.Duration { return 0 }))
	if err != nil {
		t.Fatal(err)
	}
	if !j.Wait(context.Background(), 5*time.Second) {
		t.Fatal("did not finish")
	}
	p := j.Progress()
	if p.State != Done || p.Finished != 3 || p.Ended == nil {
		t.Fatalf("progress %+v", p)
	}
	if it, ok := j.Item("1"); !ok || it.Output != "hi" {
		t.Fatalf("item %+v", it)
	}
}

func TestCancelAndBusy(t *testing.T) {
	m := &Manager{MaxRunning: 1}
	j, _ := m.Start(spec(4), fakeRun(4, func(i int) time.Duration {
		if i == 0 {
			return 0
		}
		return -1
	}))
	if _, err := m.Start(spec(1), fakeRun(1, func(int) time.Duration { return 0 })); !errors.Is(err, ErrBusy) {
		t.Fatalf("second job: %v", err)
	}
	if j.Wait(context.Background(), 50*time.Millisecond) {
		t.Fatal("finished early")
	}
	if n := m.CancelAll(); n != 1 {
		t.Fatalf("cancelled %d", n)
	}
	if !j.Wait(context.Background(), 5*time.Second) {
		t.Fatal("not cancelled")
	}
	if st := j.Progress().State; st != Cancelled {
		t.Fatalf("state %s", st)
	}
	items := j.Items()
	if items[0].Status != "ok" || items[1].Status != "cancelled" {
		t.Fatalf("items %+v", items)
	}
	if got, _ := m.Get(j.ID); got != j {
		t.Fatal("get")
	}
}

func TestKeepAndShutdown(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	m := &Manager{Keep: time.Minute, Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }}
	j, _ := m.Start(spec(1), fakeRun(1, func(int) time.Duration { return 0 }))
	j.Wait(context.Background(), 5*time.Second)
	if len(m.List()) != 1 {
		t.Fatal("job not listed")
	}
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if _, err := m.Get(j.ID); !errors.Is(err, ErrUnknown) {
		t.Fatalf("old job kept: %v", err)
	}

	long, _ := m.Start(spec(2), fakeRun(2, func(int) time.Duration { return -1 }))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if long.Progress().State != Cancelled {
		t.Fatal("shutdown did not cancel")
	}
	if _, err := m.Start(spec(1), fakeRun(1, func(int) time.Duration { return 0 })); !errors.Is(err, ErrClosed) {
		t.Fatalf("start after shutdown: %v", err)
	}
}
