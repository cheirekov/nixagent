package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestProcessesOnlyAfterAnOrder(t *testing.T) {
	oldTime, oldPause := watchTime, watchPause
	watchTime, watchPause = 20*time.Second, 100*time.Millisecond
	t.Cleanup(func() { watchTime, watchPause = oldTime, oldPause })
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	m, err := s.Find("pc1")
	if err != nil {
		t.Fatal(err)
	}
	start(t, a)
	op := key(t, s, "operator")
	view := filepath.Join(s.Dir, "machines", m.ID, "processes.json")
	eventually(t, "the agent reports", func() bool { st, _ := s.Status(m.ID); return !st.Seen.IsZero() })
	if _, err := os.Stat(view); !os.IsNotExist(err) {
		t.Fatal("processes without an order")
	}
	seq, err := s.AddOrder("pc1", proto.ActionProcesses, 0, "", time.Minute, op)
	if err != nil {
		t.Fatal(err)
	}
	var first time.Time
	eventually(t, "a sample", func() bool {
		v, ok := s.Processes(m.ID, seq)
		first = v.Seen
		return ok && v.Sample.Total > 0 && len(v.Sample.Processes) > 0
	})
	eventually(t, "a newer sample", func() bool { v, ok := s.Processes(m.ID, seq); return ok && v.Seen.After(first) })
	if err := s.StopProcesses(m.ID, seq); err != nil {
		t.Fatal(err)
	}
	asked := time.Now()
	eventually(t, "the result", func() bool { r, err := s.Result(m.ID, seq); return err == nil && r.Status == proto.StatusOK })
	if time.Since(asked) > 10*time.Second {
		t.Fatal("the agent did not stop when asked")
	}

	// A machine may answer only what it was asked.
	other, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, op)
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.client(a.path("agent.key"), a.trust(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint64{other, other + 50} {
		var res proto.ProcessResponse
		if post(context.Background(), c, addr, "/v1/processes", proto.ProcessRequest{V: proto.Version, Seq: n}, &res) == nil {
			t.Fatal("a sample was accepted without an order")
		}
	}
	if _, err := os.Stat(view); !os.IsNotExist(err) {
		t.Fatal("the last sample was not removed")
	}
}

func TestAnUpdateDoesNotWaitForProcesses(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	m, _ := s.Find("pc1")
	start(t, a)
	op := key(t, s, "operator")
	seq, err := s.AddOrder("pc1", proto.ActionProcesses, 0, "", time.Minute, op)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "a sample", func() bool { _, ok := s.Processes(m.ID, seq); return ok })
	next, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Minute, op)
	if err != nil {
		t.Fatal(err)
	}
	asked := time.Now()
	eventually(t, "the other task", func() bool { _, err := s.Result(m.ID, next); return err == nil })
	if time.Since(asked) > 15*time.Second {
		t.Fatal("the other task waited for the processes")
	}
}
