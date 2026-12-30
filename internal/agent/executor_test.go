package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

type rig struct {
	t        *testing.T
	s        hub.Store
	invite   proto.Invite
	executor *Agent
	launched int
	pinned   error
	running  bool
}

func newRig(t *testing.T) *rig {
	s, _ := setup(t)
	token, _, err := s.Invite("pc1", "test", keys(s), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g := &rig{t: t, s: s}
	if g.invite, err = proto.ParseInvite(token); err != nil {
		t.Fatal(err)
	}
	// Enrolment without a server, only so that the hub accepts orders.
	if _, err := s.Update("pc1", func(m *hub.Machine) error { m.Key = []byte("k"); return nil }); err != nil {
		t.Fatal(err)
	}
	_, dir := scratch(t, journal{})
	os.Symlink(filepath.Join(dir, "old"), currentLink)
	os.Symlink(filepath.Join(dir, "old"), systemProfile)
	oldLaunch, oldPin, oldRunning := launch, pinSystem, running
	t.Cleanup(func() { launch, pinSystem, running = oldLaunch, oldPin, oldRunning })
	launch = func(*Agent) error { g.launched++; return nil }
	pinSystem = func(*Agent, context.Context, proto.Release) error { return g.pinned }
	running = func() bool { return g.running }
	g.executor = &Agent{Dir: t.TempDir(), Kind: proto.KindNixOS, Mode: ModeApply}
	g.anchor()
	return g
}

func (g *rig) anchor() {
	g.t.Helper()
	commit, _, err := g.executor.Anchor(g.invite)
	if err != nil {
		g.t.Fatal(err)
	}
	if err := commit(); err != nil {
		g.t.Fatal(err)
	}
}

func (g *rig) task(action, base string, valid time.Duration) proto.Task {
	g.t.Helper()
	r, err := g.s.AddRelease("pc1", proto.Release{Kind: proto.KindNixOS, Path: system, Expires: time.Now().Add(time.Hour)}, key(g.t, g.s, "release"))
	if err != nil {
		g.t.Fatal(err)
	}
	seq, err := g.s.AddOrder("pc1", action, r.Seq, base, valid, key(g.t, g.s, "operator"))
	if err != nil {
		g.t.Fatal(err)
	}
	all, _ := g.s.Pending(g.invite.Machine, seq-1)
	return all[0]
}

func (g *rig) ask(want string, req executorRequest) {
	g.t.Helper()
	// Every request is a new process.
	e := &Agent{Dir: g.executor.Dir, Kind: proto.KindNixOS, Mode: ModeApply}
	_, err := e.handle(context.Background(), req)
	if (want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), want) {
		g.t.Fatalf("%v, очаквано %q", err, want)
	}
}

func (g *rig) journal() journal {
	j, err := readJournal(g.executor.path("apply.json"))
	if err != nil {
		g.t.Fatal(err)
	}
	return j
}

func TestExecutorChecksOrdersItself(t *testing.T) {
	g := newRig(t)
	base := resolve(currentLink)
	apply := func(valid time.Duration) *proto.Task {
		x := g.task(proto.ActionApply, base, valid)
		return &x
	}
	first := apply(time.Hour)

	forged := *first
	forged.Order.Sig = make([]byte, 64)
	g.ask("невалиден подпис", executorRequest{Task: &forged})
	staged := g.task(proto.ActionStage, base, time.Hour)
	g.ask("само прилага", executorRequest{Task: &staged})
	expired := apply(time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	g.ask("изтекъл срок", executorRequest{Task: expired})
	// The agent offers its own keys as the new trust.
	own := g.invite.Trust
	own.Seq, own.Operator = 9, files.Public(key(t, g.s, "release"))
	env, _ := proto.Sign(proto.DomainTrust, key(t, g.s, "operator"), own)
	var order proto.Order
	json.Unmarshal(first.Order.Payload, &order)
	order.Seq = 99
	fake, _ := proto.Sign(proto.DomainOrder, key(t, g.s, "release"), order)
	g.ask("невалиден подпис", executorRequest{Task: &proto.Task{Seq: 99, Order: fake, Release: first.Release}, Trust: []proto.Envelope{env}})
	if g.launched != 0 || g.journal().Phase != "" {
		t.Fatal("отказана поръчка стигна до дневника")
	}

	good := apply(time.Hour)
	g.ask("", executorRequest{Task: good})
	if j := g.journal(); g.launched != 1 || j.Phase != phaseNew || j.New != system || j.Base != base {
		t.Fatalf("%+v", j)
	}
	// The reply was lost or the worker never started.
	g.ask("", executorRequest{Task: good})
	if g.launched != 2 {
		t.Fatal("чакащото обновяване не беше подновено")
	}
	j := g.journal()
	j.Phase, j.OK = phaseDone, true
	files.WriteJSON(g.executor.path("apply.json"), j)
	g.ask("", executorRequest{Task: good})
	g.ask("вече е изпълнявана", executorRequest{Task: first})
	// Even without a journal the counter remains.
	os.Remove(g.executor.path("apply.json"))
	g.ask("вече е изпълнявана", executorRequest{Task: good})
	if g.launched != 2 {
		t.Fatal("поръчка беше изпълнена втори път")
	}
}

func TestExecutorSpendsFailedOrders(t *testing.T) {
	g := newRig(t)
	x := g.task(proto.ActionApply, resolve(currentLink), time.Hour)
	g.pinned = errors.New("друго съдържание")
	g.ask("друго съдържание", executorRequest{Task: &x})
	g.pinned = nil
	g.ask("вече е изпълнявана", executorRequest{Task: &x})
	y := g.task(proto.ActionApply, "/nix/store/other", time.Hour)
	g.ask("сменена на място", executorRequest{Task: &y})
	if g.launched != 0 {
		t.Fatal("обновяването започна")
	}
}

func TestExecutorFinishesInterruptedUpdate(t *testing.T) {
	g := newRig(t)
	x := g.task(proto.ActionApply, resolve(currentLink), time.Hour)
	for _, phase := range []string{phaseTest, phaseCommit, phaseRollback} {
		files.WriteJSON(g.executor.path("apply.json"), journal{Seq: 1, Phase: phase, New: system})
		before := g.launched
		g.ask("", executorRequest{})
		g.ask("", executorRequest{Task: &x})
		if g.launched != before+2 || g.journal().Seq != 1 {
			t.Fatal("прекъснатото обновяване не продължи", phase)
		}
		if _, _, err := g.executor.Anchor(g.invite); err == nil {
			t.Fatal("нова регистрация по време на обновяване")
		}
	}
	g.running = true
	before := g.launched
	g.ask("", executorRequest{Task: &x})
	if g.launched != before {
		t.Fatal("второ обновяване по време на първото")
	}
}

func TestExecutorClosesExpiredUpdate(t *testing.T) {
	g := newRig(t)
	x := g.task(proto.ActionApply, resolve(currentLink), 300*time.Millisecond)
	g.ask("", executorRequest{Task: &x})
	time.Sleep(400 * time.Millisecond)
	g.ask("изтекъл срок", executorRequest{Task: &x})
	if g.journal().Phase != phaseDone || g.launched != 1 {
		t.Fatal("изтеклото обновяване остана отворено")
	}
}

func TestExecutorFollowsSignedTrust(t *testing.T) {
	g := newRig(t)
	var chain []proto.Envelope
	for range 2 {
		st, err := g.s.UpdateTrust([]string{"127.0.0.1:2"}, keys(g.s), key(t, g.s, "recovery"), false)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, *st.Envelope)
	}
	x := g.task(proto.ActionApply, resolve(currentLink), time.Hour)
	g.ask("", executorRequest{Task: &x, Trust: chain})
	g.executor.Load()
	if g.executor.state.Trust.Seq != 3 {
		t.Fatal(g.executor.state.Trust.Seq)
	}
}

func TestExecutorWithoutAnchor(t *testing.T) {
	g := newRig(t)
	x := g.task(proto.ActionApply, resolve(currentLink), time.Hour)
	os.Remove(g.executor.path("state.json"))
	g.ask("нова покана", executorRequest{Task: &x})
}

func TestApplyThroughSocket(t *testing.T) {
	g := newRig(t)
	x := g.task(proto.ActionApply, resolve(currentLink), time.Hour)
	launch = func(e *Agent) error {
		j := g.journal()
		j.Phase, j.OK, j.Reason = phaseDone, true, "готово"
		return files.WriteJSON(e.path("apply.json"), j)
	}
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			e := &Agent{Dir: g.executor.Dir, Kind: proto.KindNixOS, Mode: ModeApply}
			e.ServeExecutor(context.Background(), c, c)
			c.Close()
		}
	}()
	a := &Agent{Dir: t.TempDir(), ExecutorDir: g.executor.Dir, ExecutorSocket: socket, Kind: proto.KindNixOS, Mode: ModeApply}
	var o proto.Order
	json.Unmarshal(x.Order.Payload, &o)
	// The download is already behind us.
	files.WriteJSON(g.executor.path("apply.json"), journal{Seq: o.Seq, Phase: phaseNew, New: system, Base: o.Base})
	if message, err := a.apply(context.Background(), queued{x, o}); err != nil || message != "готово" {
		t.Fatal(message, err)
	}
	reply, err := a.request(context.Background(), &proto.Task{Seq: 1})
	if err != nil || !strings.Contains(reply.Error, "невалиден подпис") {
		t.Fatal(reply, err)
	}
}

func TestForeignPulseIsReadSafely(t *testing.T) {
	a := &Agent{Dir: t.TempDir(), AgentDir: t.TempDir()}
	p := filepath.Join(a.AgentDir, "pulse.json")
	files.WriteJSON(p, pulse{Alive: time.Now()})
	if a.lastPulse().Alive.IsZero() {
		t.Fatal("пулсът не се чете")
	}
	real := filepath.Join(t.TempDir(), "real")
	os.Rename(p, real)
	os.Symlink(real, p)
	if !a.lastPulse().Alive.IsZero() {
		t.Fatal("връзката беше последвана")
	}
	os.Remove(p)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if !a.lastPulse().Alive.IsZero() {
		t.Fatal("прочетена е тръба")
	}
}

func TestOldInviteKeepsExecutorLimits(t *testing.T) {
	g := newRig(t)
	st, err := g.s.UpdateTrust([]string{"127.0.0.1:2"}, keys(g.s), key(t, g.s, "recovery"), false)
	if err != nil {
		t.Fatal(err)
	}
	x := g.task(proto.ActionApply, resolve(currentLink), time.Hour)
	g.ask("", executorRequest{Task: &x, Trust: []proto.Envelope{*st.Envelope}})
	j := g.journal()
	j.Phase = phaseDone
	files.WriteJSON(g.executor.path("apply.json"), j)
	g.executor.Load()
	before := g.executor.state
	g.anchor() // The invitation from the first enrolment.
	g.executor.Load()
	after := g.executor.state
	if after.Trust.Seq != 2 || after.LastOrder != before.LastOrder || after.LastRelease != before.LastRelease || !after.TimeFloor.Equal(before.TimeFloor) {
		t.Fatalf("%+v", after)
	}
	os.Remove(g.executor.path("apply.json"))
	g.ask("вече е изпълнявана", executorRequest{Task: &x})
}

func TestRootTrustReachesExecutor(t *testing.T) {
	g := newRig(t)
	st, err := g.s.UpdateTrust([]string{"127.0.0.1:2"}, keys(g.s), key(t, g.s, "recovery"), false)
	if err != nil {
		t.Fatal(err)
	}
	e := &Agent{Dir: g.executor.Dir}
	for range 2 {
		if err := e.ImportTrust(*st.Envelope); err != nil || e.state.Trust.Seq != 2 {
			t.Fatal(err)
		}
	}
	bad := *st.Envelope
	bad.Sig = make([]byte, 64)
	if e.ImportTrust(bad) == nil {
		t.Fatal("прието е неподписано доверие")
	}
}

func TestRecoverWithoutAgent(t *testing.T) {
	g := newRig(t)
	if err := g.executor.Recover(context.Background()); err != nil || g.launched != 0 {
		t.Fatal(err)
	}
	files.WriteJSON(g.executor.path("apply.json"), journal{Seq: 1, Phase: phaseTest})
	if err := g.executor.Recover(context.Background()); err != nil || g.launched != 1 {
		t.Fatal(err)
	}
}

func TestRollbackWithoutJournal(t *testing.T) {
	a, dir := scratch(t, journal{Phase: phaseTest, BootID: bootID()})
	os.Symlink(filepath.Join(dir, "new"), currentLink)
	os.Symlink(filepath.Join(dir, "old"), systemProfile)
	files.WriteMode(a.path("apply.lock"), nil, 0o600)
	os.Chmod(a.Dir, 0o500)
	defer os.Chmod(a.Dir, 0o700)
	if os.Geteuid() == 0 {
		t.Skip("root пише навсякъде")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if a.ApplyWorker(ctx, time.Second) == nil {
		t.Fatal("незаписаният дневник не беше съобщен")
	}
	if resolve(currentLink) != filepath.Join(dir, "old") {
		t.Fatal("старата система не беше върната")
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "log")); string(log) != "old test\n" {
		t.Fatalf("%q", log)
	}
}

func TestResumeEnrolment(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	token, _, _ := s.Invite("pc1", "test", keys(s), time.Hour)
	invite, _ := proto.ParseInvite(token)
	a := &Agent{Dir: t.TempDir(), Kind: proto.KindNixOS}
	if err := a.Enroll(context.Background(), invite); err != nil {
		t.Fatal(err)
	}
	if a.Enroll(context.Background(), invite) == nil {
		t.Fatal("поканата беше използвана два пъти")
	}
	os.Remove(a.path("agent.key.new"))
	a.Resume = true
	if err := a.Enroll(context.Background(), invite); err != nil {
		t.Fatal(err)
	}
}
