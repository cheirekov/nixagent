package hub

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestProcessesDoNotHideAFailedUpdate(t *testing.T) {
	dir := t.TempDir()
	s, keys := open(t, Store{Dir: filepath.Join(dir, "hub")}), filepath.Join(dir, "keys")
	if err := s.Init([]string{"localhost:7443"}, keys); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Invite("pc1", "test", keys, time.Hour); err != nil {
		t.Fatal(err)
	}
	m, err := s.Update("pc1", func(m *Machine) error { m.Key = []byte("test"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	op, err := files.ReadKey(filepath.Join(keys, "operator.key"))
	if err != nil {
		t.Fatal(err)
	}
	answer := func(action, claimed, status, message string) uint64 {
		t.Helper()
		seq, err := s.AddOrder("pc1", action, 0, "", time.Minute, op)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddResult(m.ID, proto.Result{Seq: seq, Action: claimed, Status: status, Message: message}); err != nil {
			t.Fatal(err)
		}
		return seq
	}
	// A compromised machine gives the failed update another name.
	failed := answer(proto.ActionConfig, proto.ActionProcesses, proto.StatusFailed, "bad\x1b[2J")
	for range keepOrders + 5 {
		answer(proto.ActionProcesses, proto.ActionConfig, proto.StatusOK, "")
	}
	if _, err := s.Result(m.ID, failed); err == nil {
		t.Fatal("the test needs a pruned result")
	}
	last := s.Last(m.ID)
	if last == nil || last.Seq != failed || last.Action != proto.ActionConfig || last.Status != proto.StatusFailed || strings.Contains(last.Message, "\x1b") {
		t.Fatalf("%+v", last)
	}
}

func TestClosedViewStaysClosed(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	save := func(seq uint64) bool {
		t.Helper()
		stop, err := s.saveProcesses("m", ProcessView{Seq: seq, Seen: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return stop
	}
	mkdir(t, s.machine("m"))
	if save(5) || save(6) {
		t.Fatal("an open view was stopped")
	}
	if err := s.StopProcesses("m", 5); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Processes("m", 6); !ok || !save(5) || save(6) {
		t.Fatal("closing one view changed another")
	}
	if err := s.StopProcesses("m", 6); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Processes("m", 6); ok || !save(6) {
		t.Fatal("a late sample came back")
	}
}

func mkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}
