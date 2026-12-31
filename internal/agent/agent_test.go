package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

const system = "/nix/store/00000000000000000000000000000000-nixos-system-pc1"

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func keys(s testHub) string { return s.Dir + "-keys" }

func key(t *testing.T, s testHub, name string) ed25519.PrivateKey {
	k, err := files.ReadKey(filepath.Join(keys(s), name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func serve(t *testing.T, s testHub, addr string) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- (&hub.Server{Store: s.Store}).Serve(ctx, addr, "") }()
	eventually(t, "управлението слуша", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("не се случи: " + what)
}

func setup(t *testing.T, extra ...string) (testHub, string) {
	s := open(t, hub.Store{Dir: filepath.Join(t.TempDir(), "hub")})
	addr := freeAddr(t)
	if err := s.Init(append(extra, addr), keys(s)); err != nil {
		t.Fatal(err)
	}
	return s, addr
}

func enroll(t *testing.T, s testHub, name string) *Agent {
	token, _, err := s.Invite(name, "test", keys(s), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := proto.ParseInvite(token)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{Dir: t.TempDir(), Kind: proto.KindHome, SourceFile: filepath.Join(t.TempDir(), "source.json"), Interval: time.Second}
	if err := a.Enroll(context.Background(), invite); err != nil {
		t.Fatal(err)
	}
	if err := a.Enroll(context.Background(), invite); err == nil {
		t.Fatal("поканата може да се ползва два пъти")
	}
	return a
}

func start(t *testing.T, a *Agent) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(stop)
	return stop
}

func TestMonitoringConfigAndHubRestart(t *testing.T) {
	// The first address is dead, as when the administrator is on another network.
	s, addr := setup(t, "127.0.0.1:1")
	stopHub := serve(t, s, addr)
	a := enroll(t, s, "pc1")
	exported := filepath.Join(t.TempDir(), "machine.toml")
	os.WriteFile(exported, []byte("hostname = \"pc1\"\n"), 0o600)
	files.WriteJSON(a.SourceFile, Source{Revision: "abc", Export: []string{exported, "/dev/zero"}})
	start(t, a)
	m, _ := s.Find("pc1")
	seen := func() time.Time { st, _ := s.Status(m.ID); return st.Seen }
	eventually(t, "първо обаждане", func() bool { return !seen().IsZero() })
	if st, _ := s.Status(m.ID); st.Report.MemTotal == 0 || len(st.Report.Disks) == 0 || st.Report.Revision != "abc" {
		t.Fatalf("непълен отчет: %+v", st.Report)
	}

	stopHub()
	// An order given while the hub is off waits for the next contact.
	seq, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, key(t, s, "operator"))
	if err != nil {
		t.Fatal(err)
	}
	serve(t, s, addr)
	eventually(t, "конфигурацията", func() bool { _, err := s.Result(m.ID, seq); return err == nil })
	r, _ := s.Result(m.ID, seq)
	if r.Status != proto.StatusOK || !strings.Contains(string(r.Data), `hostname = \"pc1\"`) || !strings.Contains(string(r.Data), "не е обикновен файл") {
		t.Fatalf("%+v %s", r, r.Data)
	}

	if err := s.Revoke("pc1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	last := seen()
	time.Sleep(3 * time.Second)
	if !seen().Equal(last) {
		t.Fatal("отнетият достъп още работи")
	}
}

func TestReinstallKeepsID(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	first := enroll(t, s, "pc1")
	second := enroll(t, s, "pc1")
	first.Load()
	second.Load()
	if first.state.Machine != second.state.Machine {
		t.Fatal("ID се смени")
	}
	m, _ := s.Find("pc1")
	k, _ := files.ReadKey(second.path("agent.key"))
	if m.Epoch != 2 || string(m.Key) != string(files.Public(k)) {
		t.Fatal("новият ключ не замени стария")
	}
}

func TestWrongHubIsRefused(t *testing.T) {
	s, addr := setup(t)
	stop := serve(t, s, addr)
	a := enroll(t, s, "pc1")
	stop()
	other, _ := setup(t)
	serve(t, other, addr)
	a.Load()
	c, err := a.client(a.path("agent.key"), a.state.Trust, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.poll(context.Background(), c, 0); err == nil || !strings.Contains(err.Error(), "друго управление") {
		t.Fatalf("%v", err)
	}
}

func TestMoveToNewHubKeyAndAddress(t *testing.T) {
	s, addr := setup(t)
	stop := serve(t, s, addr)
	a := enroll(t, s, "pc1")
	start(t, a)
	m, _ := s.Find("pc1")
	eventually(t, "обаждане", func() bool { st, _ := s.Status(m.ID); return !st.Seen.IsZero() })
	next := freeAddr(t)
	os.Rename(filepath.Join(s.Dir, "hub.key"), filepath.Join(s.Dir, "old"))
	if _, err := files.EnsureKey(filepath.Join(s.Dir, "hub.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateTrust([]string{next}, keys(s), key(t, s, "operator"), true); err == nil {
		t.Fatal("друг ключ може да сменя доверието")
	}
	if _, err := s.UpdateTrust([]string{next}, keys(s), key(t, s, "recovery"), false); err == nil {
		t.Fatal("нов ключ на управлението мина без потвърждение")
	}
	if _, err := s.UpdateTrust([]string{next}, keys(s), key(t, s, "recovery"), true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "новото доверие", func() bool {
		var st State
		return files.ReadJSON(a.path("state.json"), &st) == nil && st.Trust.Seq == 2
	})
	stop()
	moved := time.Now()
	serve(t, s, next)
	eventually(t, "обаждане на новия адрес", func() bool { st, _ := s.Status(m.ID); return st.Seen.After(moved) && st.TrustSeq == 2 })
}

func TestTaskChecks(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	enroll(t, s, "pc2")
	fresh := func() *Agent {
		a := enroll(t, s, "pc1")
		a.Load()
		a.Kind, a.Mode = proto.KindNixOS, ModeApply
		return a
	}
	release, operator := key(t, s, "release"), key(t, s, "operator")
	rel := func(name string, kind string, valid time.Duration) uint64 {
		r, err := s.AddRelease(name, proto.Release{Kind: kind, Path: system, Expires: time.Now().Add(valid)}, release)
		if err != nil {
			t.Fatal(err)
		}
		return r.Seq
	}
	task := func(name string, rel uint64, valid time.Duration, k ed25519.PrivateKey) proto.Task {
		seq, err := s.AddOrder(name, proto.ActionStage, rel, "", valid, k)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := s.Find(name)
		all, _ := s.Pending(m.ID, seq-1)
		return all[0]
	}
	now := time.Now()

	a := fresh()
	old := task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Hour, operator)
	good := task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Hour, operator)
	if _, err := a.checkTask(good, now); err != nil {
		t.Fatal(err)
	}
	tampered := good
	tampered.Order.Payload = []byte(strings.Replace(string(good.Order.Payload), "stage", "apply", 1))
	swapped := task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Hour, operator)
	swapped.Release = good.Release
	cross := task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Hour, operator)
	cross.Release = &proto.Envelope{Payload: cross.Order.Payload, Sig: cross.Order.Sig}
	lone := task("pc1", 0, time.Hour, operator)
	// The registry refuses such an order itself, so this one is signed again here.
	forged := task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Hour, operator)
	var order proto.Order
	json.Unmarshal(forged.Order.Payload, &order)
	forged.Order, _ = proto.Sign(proto.DomainOrder, release, order)
	for name, c := range map[string]struct {
		task proto.Task
		now  time.Time
		want string
	}{
		"повторена":          {good, now, "вече е изпълнявана"},
		"стара":              {old, now, "вече е изпълнявана"},
		"променена":          {tampered, now, "невалиден подпис"},
		"друго издание":      {swapped, now, "друго издание"},
		"поръчка за издание": {cross, now, "невалиден подпис"},
		"без издание":        {lone, now, "липсва разрешение"},
		"чужда машина":       {task("pc2", rel("pc2", proto.KindNixOS, time.Hour), time.Hour, operator), now, "друга машина"},
		"чужд ключ":          {forged, now, "невалиден подпис"},
		"изтекла поръчка":    {task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Minute, operator), now.Add(2 * time.Minute), "изтекъл срок"},
		"изтекло издание":    {task("pc1", rel("pc1", proto.KindNixOS, time.Minute), time.Hour, operator), now.Add(2 * time.Minute), "изтекло"},
		"друг вид":           {task("pc1", rel("pc1", proto.KindHome, time.Hour), time.Hour, operator), now, "изданието е за"},
		"часовник назад":     {task("pc1", rel("pc1", proto.KindNixOS, time.Hour), time.Hour, operator), now.Add(-time.Hour), "часовникът"},
	} {
		before, beforeRelease := a.state.LastOrder, a.state.LastRelease
		if _, err := a.checkTask(c.task, c.now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if a.state.LastOrder != before || a.state.LastRelease != beforeRelease {
			t.Errorf("%s: отказаната задача промени състоянието", name)
		}
	}
	// A reinstalled machine has no memory, so the invitation carries the limits.
	if _, err := fresh().checkTask(good, now); err == nil {
		t.Error("преинсталирана машина прие стара задача")
	}
}

func TestStorePaths(t *testing.T) {
	for p, want := range map[string]bool{
		system: true, system + "/bin": false, system + ".drv": false, "/nix/store/../etc": false, "/etc": false,
		"/nix/store/00000000000000000000000000000000-x; reboot": false, "--help": false,
	} {
		if proto.ValidStorePath(p) != want {
			t.Error(p)
		}
	}
}

func scratch(t *testing.T, j journal) (*Agent, string) {
	dir := t.TempDir()
	oldProfile, oldCurrent, oldLock := systemProfile, currentLink, activationLock
	activationLock = filepath.Join(dir, "lock")
	systemProfile, currentLink = filepath.Join(dir, "profile"), filepath.Join(dir, "current")
	t.Cleanup(func() { systemProfile, currentLink, activationLock = oldProfile, oldCurrent, oldLock })
	for _, n := range []string{"old", "new", "other"} {
		os.MkdirAll(filepath.Join(dir, n, "bin"), 0o755)
		os.WriteFile(filepath.Join(dir, n, "bin/switch-to-configuration"),
			[]byte("#!/bin/sh\necho "+n+" $1 >> "+dir+"/log\nif [ $1 = test ]; then ln -sfn "+dir+"/"+n+" "+currentLink+"; fi\n"), 0o755)
	}
	j.Old, j.OldProfile, j.New = filepath.Join(dir, "old"), filepath.Join(dir, "old"), filepath.Join(dir, "new")
	a := &Agent{Dir: t.TempDir()}
	if err := files.WriteJSON(a.path("apply.json"), j); err != nil {
		t.Fatal(err)
	}
	return a, dir
}

func outcome(t *testing.T, a *Agent) journal {
	if err := a.ApplyWorker(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	var j journal
	files.ReadJSON(a.path("apply.json"), &j)
	if j.Phase != phaseDone {
		t.Fatalf("незавършено: %+v", j)
	}
	return j
}

func TestInterruptedUpdates(t *testing.T) {
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "nix-env"), []byte("#!/bin/sh\nln -sfn \"$4\" \"$2\"\n"), 0o755)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	for name, c := range map[string]struct {
		j                journal
		current, profile string
		log, end         string
		ok               bool
	}{
		"ток по време на пробата":               {journal{Phase: phaseTest, BootID: "друг"}, "old", "old", "", "old", false},
		"процесът е спрян по време на пробата":  {journal{Phase: phaseTest, BootID: bootID()}, "new", "old", "old test\n", "old", false},
		"ток след потвърждаване, стара система": {journal{Phase: phaseCommit, BootTouched: true}, "old", "new", "old boot\nold test\n", "old", false},
		"прекъснато записване":                  {journal{Phase: phaseCommit, BootTouched: true}, "new", "old", "new boot\n", "new", true},
		// The profile is already back, but the boot loader may still start the new system.
		"сменена на място по време на пробата":   {journal{Phase: phaseTest, BootID: bootID()}, "other", "other", "", "other", false},
		"сменена на място преди записването":     {journal{Phase: phaseCommit, BootTouched: true}, "other", "other", "", "other", false},
		"сменена на място по време на връщането": {journal{Phase: phaseRollback, BootTouched: true}, "other", "other", "", "other", false},
		"ток по време на връщането":              {journal{Phase: phaseRollback, BootTouched: true}, "new", "old", "old boot\nold test\n", "old", false},
	} {
		t.Run(name, func(t *testing.T) {
			a, dir := scratch(t, c.j)
			os.Symlink(filepath.Join(dir, c.current), currentLink)
			os.Symlink(filepath.Join(dir, c.profile), systemProfile)
			j := outcome(t, a)
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			if j.OK != c.ok || string(log) != c.log {
				t.Fatalf("ok=%v log=%q reason=%s", j.OK, log, j.Reason)
			}
			if end := filepath.Join(dir, c.end); resolve(systemProfile) != end || resolve(currentLink) != end {
				t.Fatal("профилът и системата се разминават")
			}
		})
	}
}

func TestConfirmNeedsSteadyProof(t *testing.T) {
	old := checkPause
	checkPause = 10 * time.Millisecond
	defer func() { checkPause = old }()
	a, dir := scratch(t, journal{})
	os.Symlink(filepath.Join(dir, "new"), currentLink)
	units, err := monitor.FailedUnits(context.Background(), false)
	if err != nil {
		t.Skip("няма systemd")
	}
	j := journal{New: filepath.Join(dir, "new"), Switched: time.Now().Add(-time.Second), Failed: units}
	// beats is how many signs of life the new agent gives before it dies.
	check := func(beats int, contact bool, started time.Time, want string) {
		t.Helper()
		os.Remove(a.path("pulse.json"))
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; i < beats; i++ {
				p := pulse{Started: started, Alive: time.Now()}
				if contact {
					p.Contact = time.Now()
				}
				files.WriteJSON(a.path("pulse.json"), p)
				select {
				case <-stop:
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
		}()
		got := a.confirm(context.Background(), j, 2*time.Second)
		close(stop)
		<-done
		if !strings.Contains(got, want) || (want == "") != (got == "") {
			t.Fatalf("%q, очаквано %q", got, want)
		}
	}
	now := time.Now()
	check(0, false, now, "агентът не работи")
	check(1000, false, now, "не успя да се свърже")
	check(1, true, now, "не беше потвърдена")
	check(1000, true, now.Add(-time.Minute), "агентът не работи") // The old process is still there.
	check(1000, true, now, "")
}

func TestEnrolmentSurvivesLostAnswer(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	token, _, _ := s.Invite("pc1", "test", keys(s), time.Hour)
	invite, _ := proto.ParseInvite(token)
	a := &Agent{Dir: t.TempDir(), Kind: proto.KindHome}
	k, _ := files.EnsureKey(a.path("agent.key.new"))
	// The hub accepted the key, but the machine never heard about it.
	if err := s.Enroll(proto.EnrollRequest{Machine: invite.Machine, Secret: invite.Secret}, files.Public(k)); err != nil {
		t.Fatal(err)
	}
	if err := a.Enroll(context.Background(), invite); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.Find("pc1"); m.Epoch != 1 {
		t.Fatal("регистрацията се брои два пъти")
	}
}

func TestTrustIsAdoptedOnlyWhenSaved(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	a.Load()
	st, err := s.UpdateTrust([]string{"127.0.0.1:2"}, keys(s), key(t, s, "recovery"), false)
	if err != nil {
		t.Fatal(err)
	}
	dir := a.Dir
	a.Dir = filepath.Join(dir, "missing")
	if a.adoptTrust(*st.Envelope) == nil || a.state.Trust.Seq != 1 {
		t.Fatal("незаписано доверие влезе в сила")
	}
	a.Dir = dir
	if err := a.OfferTrust(*st.Envelope); err != nil {
		t.Fatal(err)
	}
	a.importTrust()
	if a.state.Trust.Seq != 2 {
		t.Fatal("доверието не е прието")
	}
}

func TestInterruptedCounterNeverReusesNumber(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	enroll(t, s, "pc1")
	op := key(t, s, "operator")
	first, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, op)
	if err != nil {
		t.Fatal(err)
	}
	// An old copy of the record, as after restoring half a backup.
	s.Update("pc1", func(m *hub.Machine) error { m.NextOrder = first; return nil })
	if _, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, op); err == nil {
		t.Fatal("номерът беше използван повторно")
	}
	if _, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, op); err != nil {
		t.Fatal(err)
	}
}

func TestLargeResultsAreSentInParts(t *testing.T) {
	big := []byte("\"" + strings.Repeat("x", 600<<10) + "\"")
	all := []proto.Result{{Seq: 1, Data: big}, {Seq: 2, Data: big}, {Seq: 3}}
	if got := batch(all); len(got) != 1 {
		t.Fatal(len(got))
	}
	if got := batch(all[1:]); len(got) != 2 {
		t.Fatal(len(got))
	}
}

func TestInviteUsesOnlySignedTrust(t *testing.T) {
	s, addr := setup(t)
	file := filepath.Join(s.Dir, "trust.json")
	good, _ := s.Trust()
	readable, unsigned, foreign := good, good, good
	readable.Trust.Hub, readable.Trust.Addrs = good.Trust.Release, []string{"evil:1"}
	unsigned.Envelope = nil
	env, _ := proto.Sign(proto.DomainTrust, key(t, s, "operator"), good.Trust)
	foreign.Envelope = &env
	files.WriteJSON(file, readable)
	token, _, err := s.Invite("pc1", "test", keys(s), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if i, _ := proto.ParseInvite(token); i.Trust.Addrs[0] != addr || string(i.Trust.Hub) != string(good.Trust.Hub) {
		t.Fatal("поканата взе неподписани данни")
	}
	refused := func(what string, st hub.StoredTrust) {
		t.Helper()
		files.WriteJSON(file, st)
		if _, _, err := s.Invite("pc1", "test", keys(s), time.Hour); err == nil {
			t.Fatal("поканата прие " + what)
		}
	}
	refused("неподписано доверие", unsigned)
	refused("чужд подпис", foreign)
	files.WriteJSON(file, good)
	if _, err := s.UpdateTrust(nil, keys(s), key(t, s, "recovery"), false); err != nil {
		t.Fatal(err)
	}
	refused("старо доверие", good)
}

func TestLocalChangeRefusesOrder(t *testing.T) {
	_, dir := scratch(t, journal{})
	at := func(current, profile string) {
		os.Remove(currentLink)
		os.Remove(systemProfile)
		os.Symlink(filepath.Join(dir, current), currentLink)
		os.Symlink(filepath.Join(dir, profile), systemProfile)
	}
	base := filepath.Join(dir, "old")
	at("old", "old")
	if err := checkBase(base); err != nil {
		t.Fatal(err)
	}
	at("other", "other")
	if checkBase(base) == nil {
		t.Fatal("смяната на място не беше забелязана")
	}
	at("old", "other")
	if checkBase(base) == nil {
		t.Fatal("чакащата система не беше забелязана")
	}
}

func TestNewerReleaseReplacesQueuedApply(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	a.Load()
	a.Kind, a.Mode = proto.KindNixOS, ModeApply
	for _, action := range []string{proto.ActionApply, proto.ActionStage} {
		r, err := s.AddRelease("pc1", proto.Release{Kind: proto.KindNixOS, Path: system, Expires: time.Now().Add(time.Hour)}, key(t, s, "release"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddOrder("pc1", action, r.Seq, "", time.Hour, key(t, s, "operator")); err != nil {
			t.Fatal(err)
		}
	}
	tasks, _ := s.Pending(a.state.Machine, 0)
	var zero time.Duration
	a.clockOffset = &zero
	for _, task := range tasks {
		if _, err := a.checkTask(task, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.recheck(tasks[0]); err == nil || !strings.Contains(err.Error(), "изместена") {
		t.Fatal(err)
	}
	if _, err := a.recheck(tasks[1]); err != nil {
		t.Fatal(err)
	}
}

func TestModeLimitsActions(t *testing.T) {
	for mode, want := range map[string]int{"": 2, ModeReport: 2, ModeStage: 3, ModeApply: 4} {
		if got := (&Agent{Kind: proto.KindNixOS, Mode: mode}).capabilities(); len(got) != want {
			t.Error(mode, got)
		}
	}
}

func TestUnsavedTasksAreForgotten(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	a.Load()
	a.wake, a.work = make(chan struct{}, 1), make(chan struct{}, 1)
	if _, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, key(t, s, "operator")); err != nil {
		t.Fatal(err)
	}
	tasks, _ := s.Pending(a.state.Machine, 0)
	dir := a.Dir
	a.Dir = filepath.Join(dir, "missing")
	res := proto.PollResponse{V: proto.Version, Time: time.Now(), Tasks: tasks}
	if a.accept(res) == nil || len(a.state.Queue) != 0 || a.state.LastOrder != 0 {
		t.Fatal("незаписаната задача остана в паметта")
	}
	a.Dir = dir
	if err := a.accept(res); err != nil || len(a.state.Queue) != 1 {
		t.Fatal(err)
	}
	a.Dir = filepath.Join(dir, "missing")
	if a.record(proto.Result{Seq: 1}) || len(a.state.Queue) != 1 || len(a.state.Results) != 0 {
		t.Fatal("незаписаният резултат остана в паметта")
	}
	a.Dir = dir
	if !a.record(proto.Result{Seq: 1}) || len(a.state.Queue) != 0 || len(a.state.Results) != 1 {
		t.Fatal("резултатът не е записан")
	}
}

func TestExportedPathBelongsToRoot(t *testing.T) {
	if _, err := protected("/etc/passwd", 0); err != nil {
		t.Skip(err)
	}
	link := filepath.Join(t.TempDir(), "machine.toml")
	os.Symlink("/etc/passwd", link)
	if _, err := protected(link, 0); err == nil {
		t.Fatal("приета е връзка в чужда директория")
	}
}

func TestPackKeepsSecretsApart(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	n, err := s.SetNetwork([]string{"tcp://hub.example.com:11020"})
	if err != nil {
		t.Fatal(err)
	}
	addresses, secrets := map[string]bool{}, map[string]bool{}
	registered := func() string {
		data, _ := os.ReadFile(filepath.Join(s.Dir, "network-credentials.json"))
		return string(data)
	}
	for _, name := range []string{"pc1", "pc2", "pc1"} {
		dir := filepath.Join(t.TempDir(), "out")
		if _, err := s.Pack(name, "test", ModeReport, nil, keys(s), dir, time.Hour); err != nil {
			t.Fatal(err)
		}
		public, _ := os.ReadFile(filepath.Join(dir, hub.ProfileFile))
		var p hub.Profile
		var sec hub.Secrets
		files.ReadJSON(filepath.Join(dir, hub.ProfileFile), &p)
		files.ReadJSON(filepath.Join(dir, hub.SecretsFile), &sec)
		if strings.Contains(string(public), n.Secret) || strings.Contains(string(public), "nixagent1.") ||
			sec.NetworkSecret == "" || strings.Contains(sec.Invite+sec.NetworkSecret, n.Secret) || strings.Contains(registered(), sec.NetworkSecret) {
			t.Fatal("тайната не е отделена")
		}
		if st, _ := os.Stat(filepath.Join(dir, hub.SecretsFile)); st.Mode().Perm() != 0o600 {
			t.Fatal(st.Mode())
		}
		if _, err := proto.ParseInvite(sec.Invite); err != nil {
			t.Fatal(err)
		}
		addresses[p.Network.Address] = true
		secrets[sec.NetworkSecret] = true
	}
	// A new pack replaces the access of the machine and revoking removes only its own.
	if len(secrets) != 3 || strings.Count(registered(), "pubkey") != 2 {
		t.Fatal("удостоверенията не са отделни", registered())
	}
	if err := s.Revoke("pc1"); err != nil || strings.Count(registered(), "pubkey") != 1 {
		t.Fatal("достъпът до мрежата не е отнет", err, registered())
	}
	if len(addresses) != 2 {
		t.Fatal("машините не пазят различни адреси", addresses)
	}
}

func TestPublicAddressesHaveNoCredentials(t *testing.T) {
	s, _ := setup(t)
	for _, p := range []string{"tcp://u:hidden@hub:1", "tcp://hub:1?token=hidden", "tcp://hub:1/hidden", "tcp://hub:hidden:1", "tcp://hub", "hidden"} {
		if _, err := s.SetNetwork([]string{p}); err == nil || strings.Contains(err.Error(), "hidden") {
			t.Error(p, err)
		}
	}
	good := "cache-1:" + strings.Repeat("A", 43) + "="
	for u, ok := range map[string]bool{
		"https://cache.example.com": true, "https://cache.example.com:8443/team-a/~x/": true, "http://[fd00::1]:5000": true, "https://cache.example.com.:443": true,
		"s3://bucket?region=eu-west-1&endpoint=minio.lan": true, "s3://b?endpoint=https://minio.lan:9000": true,
		"https://u:p@cache": false, "https://cache:hidden": false, "https://cache?token=x": false, "https://cache#x": false, "https://cache/#": false,
		"https://cache/0123456789abcdef0123456789abcdef": false, "https://cache/u%3Ap": false, "https://cache/a//b": false,
		"https://cache/\nhidden": false, "https://cache\n": false, "https://cache?region=a&&profile=b": false, "https://cache?": false,
		"s3://b?endpoint=a&endpoint=b": false, "s3://b?endpoint=u%3Ap%40h": false, "s3://b?endpoint=https://minio/0123456789abcdef0123456789abcdef": false,
		"s3://b?profile=0123456789abcdef0123456789abcdef": false, "cache": false, "": false,
	} {
		if err := hub.CheckCache(hub.ProfileCache{URL: u, Key: good}); (err == nil) != ok || err != nil && strings.Contains(err.Error(), "hidden") {
			t.Errorf("%q %v", u, err)
		}
	}
	for _, k := range []string{"", "k", "hidden", good + "x", "a:" + strings.Repeat("A", 87) + "="} {
		if err := hub.CheckCache(hub.ProfileCache{URL: "https://cache", Key: k}); err == nil {
			t.Error("приет е ключ", k)
		}
		if _, err := s.Pack("pc9", "", "report", &hub.ProfileCache{URL: "https://cache", Key: k}, keys(s), t.TempDir(), time.Hour); err == nil {
			t.Error("pack прие ключ", k)
		}
	}
}

func TestTrustChangesWhileTasksAreChecked(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	a.Load()
	if _, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, key(t, s, "operator")); err != nil {
		t.Fatal(err)
	}
	tasks, _ := s.Pending(a.state.Machine, 0)
	var zero time.Duration
	a.clockOffset = &zero
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			a.recheck(tasks[0])
		}
	}()
	for range 5 {
		st, err := s.UpdateTrust(nil, keys(s), key(t, s, "recovery"), false)
		if err != nil {
			t.Fatal(err)
		}
		a.OfferTrust(*st.Envelope)
		a.importTrust()
	}
	<-done
}
