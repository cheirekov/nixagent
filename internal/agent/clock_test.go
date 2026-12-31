package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func clockIs(t *testing.T, synced bool) {
	old := synchronized
	synchronized = func() bool { return synced }
	t.Cleanup(func() { synchronized = old })
}

// lying is a machine and the answers of a hub that chooses what to deliver and
// what time to claim. The orders are signed by the real administrator.
type lying struct {
	t *testing.T
	s testHub
	a *Agent
}

func newLying(t *testing.T) *lying {
	s, addr := setup(t)
	serve(t, s, addr)
	old := currentLink
	currentLink = filepath.Join(t.TempDir(), "current")
	t.Cleanup(func() { currentLink = old })
	g := &lying{t: t, s: s, a: enroll(t, s, "pc1")}
	g.restart()
	return g
}

// restart keeps only what is on disk.
func (g *lying) restart() {
	g.t.Helper()
	a := &Agent{Dir: g.a.Dir, Kind: proto.KindNixOS, Mode: ModeApply}
	a.wake, a.work = make(chan struct{}, 1), make(chan struct{}, 1)
	if err := a.Load(); err != nil {
		g.t.Fatal(err)
	}
	g.a = a
}

// passes lets time go by on the machine without waiting for it.
func (g *lying) passes(d time.Duration) { g.a.heard = g.a.heard.Add(-d) }

func (g *lying) order(action string, valid time.Duration) proto.Task {
	g.t.Helper()
	var release uint64
	if action != proto.ActionConfig {
		r, err := g.s.AddRelease("pc1", proto.Release{Kind: proto.KindNixOS, Path: system, Expires: time.Now().Add(1000 * time.Hour)}, key(g.t, g.s, "release"))
		if err != nil {
			g.t.Fatal(err)
		}
		release = r.Seq
	}
	seq, err := g.s.AddOrder("pc1", action, release, "", valid, key(g.t, g.s, "operator"))
	if err != nil {
		g.t.Fatal(err)
	}
	all, _ := g.s.Pending(g.a.state.Machine, seq-1)
	return all[0]
}

// answer delivers tasks with the claimed time and returns the refusal of the last one.
func (g *lying) answer(claimed time.Time, tasks ...proto.Task) string {
	g.t.Helper()
	g.a.state.Results = nil
	if err := g.a.accept(proto.PollResponse{V: proto.Version, Time: claimed, Tasks: tasks}); err != nil {
		g.t.Fatal(err)
	}
	if n := len(g.a.state.Results); n > 0 {
		return g.a.state.Results[n-1].Message
	}
	return ""
}

func (g *lying) refused(got string) {
	g.t.Helper()
	if !strings.Contains(got, "изтекъл срок") {
		g.t.Fatalf("задържаната поръчка не е отказана: %q", got)
	}
}

func TestHeldOrder(t *testing.T) {
	start := time.Now()
	t.Run("върнат час", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		held := g.order(proto.ActionStage, time.Hour)
		g.answer(start.Add(2 * time.Hour))
		g.refused(g.answer(start.Add(time.Minute), held))
	})
	t.Run("върнат час след рестарт", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		held := g.order(proto.ActionStage, time.Hour)
		g.answer(start.Add(2 * time.Hour))
		g.restart()
		g.refused(g.answer(start.Add(time.Minute), held))
	})
	t.Run("спрян час", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		held := g.order(proto.ActionStage, time.Hour)
		for range 5 {
			g.answer(start.Add(time.Minute))
			g.passes(20 * time.Minute)
		}
		g.refused(g.answer(start.Add(time.Minute), held))
	})
	t.Run("спрян час, по-стар от подписания", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		day := start.Add(-24 * time.Hour)
		if got := g.answer(day, g.order(proto.ActionConfig, time.Hour)); got != "" {
			t.Fatal(got)
		}
		held := g.order(proto.ActionStage, time.Hour)
		for range 5 {
			g.answer(day)
			g.passes(20 * time.Minute)
		}
		g.refused(g.answer(day, held))
	})
	t.Run("сверен часовник", func(t *testing.T) {
		clockIs(t, true)
		g := newLying(t)
		held := g.order(proto.ActionStage, 10*time.Millisecond)
		time.Sleep(20 * time.Millisecond)
		g.refused(g.answer(start.Add(-time.Hour), held))
	})
	t.Run("изтекла в опашката", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		task := g.order(proto.ActionStage, time.Hour)
		if got := g.answer(start, task); got != "" {
			t.Fatal(got)
		}
		if _, err := g.a.recheck(task); err != nil {
			t.Fatal(err)
		}
		g.answer(start.Add(2 * time.Hour))
		if _, err := g.a.recheck(task); err == nil || !strings.Contains(err.Error(), "изтекъл срок") {
			t.Fatal(err)
		}
	})
	t.Run("по-стара от системата", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		held := g.order(proto.ActionStage, time.Hour)
		os.MkdirAll(filepath.Join(currentLink, "etc"), 0o755)
		day := start.AddDate(0, 0, 3).UTC().Format("20060102")
		os.WriteFile(filepath.Join(currentLink, "etc/os-release"), []byte("ID=nixos\nBUILD_ID=\"26.11."+day+".a70507a\"\n"), 0o644)
		g.refused(g.answer(start, held))
	})
	t.Run("по-стара от вече приета", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		held, newer := g.order(proto.ActionStage, time.Hour), g.order(proto.ActionConfig, time.Hour)
		g.answer(start, newer)
		if got := g.answer(start, held); !strings.Contains(got, "е стара") {
			t.Fatal(got)
		}
	})
}

func TestHonestHubWithWrongClocks(t *testing.T) {
	t.Run("сверена машина и грешен час на управлението", func(t *testing.T) {
		clockIs(t, true)
		g := newLying(t)
		if got := g.answer(time.Now().AddDate(1, 0, 0), g.order(proto.ActionStage, time.Hour)); got != "" {
			t.Fatal(got)
		}
	})
	t.Run("управлението е малко назад", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		if got := g.answer(time.Now().Add(-20*time.Minute), g.order(proto.ActionStage, time.Hour)); got != "" {
			t.Fatal(got)
		}
	})
	t.Run("бърз часовник на машината", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		at := time.Now()
		g.answer(at)
		// Two months in which the machine counts half a second too much every thousand.
		for range 60 {
			at = at.Add(24 * time.Hour)
			g.passes(24*time.Hour + 43*time.Second)
			g.answer(at)
		}
		if ahead := g.a.now().Sub(at); ahead > time.Minute {
			t.Fatal("машината избърза с", ahead)
		}
	})
	t.Run("сверяването поправя прекалено напреднал час", func(t *testing.T) {
		clockIs(t, false)
		g := newLying(t)
		g.a.state.TimeFloor = time.Now().AddDate(1, 0, 0) // from an enrolment
		g.answer(time.Now().AddDate(1, 0, 0))
		g.refused(g.answer(time.Now(), g.order(proto.ActionStage, time.Hour)))
		synchronized = func() bool { return true }
		g.answer(time.Now())
		synchronized = func() bool { return false }
		g.restart()
		if got := g.answer(time.Now(), g.order(proto.ActionStage, time.Hour)); got != "" {
			t.Fatal(got)
		}
	})
}

func TestClockIsWrittenRarely(t *testing.T) {
	clockIs(t, false)
	g := newLying(t)
	at := time.Now()
	saved := func() time.Time {
		var st State
		if err := files.ReadJSON(g.a.path("state.json"), &st); err != nil {
			t.Fatal(err)
		}
		return st.Clock
	}
	g.answer(at)
	first := saved()
	g.answer(at.Add(clockStep / 2))
	if !saved().Equal(first) {
		t.Fatal("часът се записва при всяко обаждане")
	}
	g.answer(at.Add(2 * clockStep))
	if !saved().After(first) {
		t.Fatal("часът не е записан")
	}
	// The reports go on when the disk is full.
	g.a.Dir = filepath.Join(g.a.Dir, "missing")
	g.answer(at.Add(4 * clockStep))
}

func TestNewerOrderCancelsWaitingOnes(t *testing.T) {
	clockIs(t, false)
	g := newLying(t)
	apply, watch := g.order(proto.ActionApply, time.Hour), g.order(proto.ActionConfig, time.Hour)
	g.answer(time.Now(), apply, watch)
	// Looking at a machine must not stop its update.
	if _, err := g.a.recheck(apply); err != nil {
		t.Fatal(err)
	}
	var o proto.Order
	proto.Open(proto.DomainOrder, g.a.state.Trust.Operator, apply.Order, &o)
	// The same release again, so only the number of the order differs.
	seq, err := g.s.AddOrder("pc1", proto.ActionStage, o.Release, "", time.Hour, key(t, g.s, "operator"))
	if err != nil {
		t.Fatal(err)
	}
	all, _ := g.s.Pending(g.a.state.Machine, seq-1)
	g.answer(time.Now(), all[0])
	if _, err := g.a.recheck(apply); err == nil || !strings.Contains(err.Error(), "отменена") {
		t.Fatal(err)
	}
	for _, task := range []proto.Task{watch, all[0]} {
		if _, err := g.a.recheck(task); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOrderExpiresWhileTheExecutorIsBusy(t *testing.T) {
	clockIs(t, false)
	g := newLying(t)
	old := running
	running = func() bool { return false }
	t.Cleanup(func() { running = old })
	apply := g.order(proto.ActionApply, time.Hour)
	g.answer(time.Now(), apply)
	g.a.ExecutorSocket = filepath.Join(t.TempDir(), "executor.sock")
	l, err := net.Listen("unix", g.a.ExecutorSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	asked := make(chan struct{}, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, c)
			g.a.mu.Lock()
			g.passes(2 * time.Hour)
			g.a.mu.Unlock()
			json.NewEncoder(c).Encode(executorReply{V: proto.Version, Busy: true})
			c.Close()
			asked <- struct{}{}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := g.a.handOver(ctx, g.a.state.Queue[0]); err == nil || !strings.Contains(err.Error(), "изтекъл срок") {
		t.Fatal(err)
	}
	if len(asked) != 1 {
		t.Fatal("изпълнителят е питан", len(asked))
	}
}
