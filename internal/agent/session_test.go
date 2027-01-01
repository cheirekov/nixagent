package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
	"github.com/cheirekov/nixagent/internal/stream"
)

func hostKey() string {
	key := make([]byte, 32)
	rand.Read(key)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), key...))
}

// allow gives the agent a local service that repeats what it hears.
func allow(t *testing.T, a *Agent, limit time.Duration) string {
	dir := t.TempDir()
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	key := hostKey()
	a.SessionSocket, a.SessionHostKey, a.SessionMax = l.Addr().String(), filepath.Join(dir, "host.pub"), limit
	if err := os.WriteFile(a.SessionHostKey, []byte(key+" comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

type opened struct {
	io.ReadWriteCloser
	lines *bufio.Reader
	host  string
}

func openSession(t *testing.T, s testHub, name string, valid time.Duration) (*opened, error) {
	t.Helper()
	m, err := s.Find(name)
	if err != nil {
		t.Fatal(err)
	}
	// The tests begin without a record of the known machines.
	if _, err := hub.Remember(s.Store, keys(s)).Find(name); err != nil {
		t.Fatal(err)
	}
	// A session takes the whole connection to the registry, as in the command.
	conn, order, err := open(t, s.Store).Admin.OpenSession(context.Background(), m, valid, key(t, s, "operator"))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { conn.Close() })
	o := &opened{ReadWriteCloser: conn, lines: bufio.NewReader(conn)}
	line, err := stream.Line(o.lines, proto.SessionHelloLimit)
	if err != nil {
		t.Fatal(err)
	}
	if o.host, err = proto.OpenSession(m.Key, m.ID, order, line); err != nil {
		t.Fatal(err)
	}
	return o, nil
}

func (o *opened) echo(t *testing.T, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	go o.Write(data)
	back := make([]byte, size)
	if _, err := io.ReadFull(o.lines, back); err != nil || !bytes.Equal(data, back) {
		t.Fatal("байтовете са различни", err)
	}
}

// ended waits until the other side has closed.
func (o *opened) ended(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, o.lines); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("сесията не спря")
	}
}

func results(s testHub, name string) []proto.Result {
	m, _ := s.Find(name)
	all, _ := s.Results(m.ID, 100)
	return all
}

func machineOnline(t *testing.T, s testHub, name string) {
	t.Helper()
	m, _ := s.Find(name)
	eventually(t, "първо обаждане", func() bool { st, _ := s.Status(m.ID); return !st.Seen.IsZero() })
}

func TestSessionCarriesBytes(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	host := allow(t, a, time.Hour)
	start(t, a)
	machineOnline(t, s, "pc1")
	one, err := openSession(t, s, "pc1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if one.host != host {
		t.Fatal("друг SSH ключ", one.host)
	}
	one.echo(t, 3<<20)
	// A session is not in the queue, so an ordinary order runs meanwhile.
	seq, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, key(t, s, "operator"))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := s.Find("pc1")
	eventually(t, "друга задача по време на сесия", func() bool { _, err := s.Result(m.ID, seq); return err == nil })
	for range maxSessions - 1 {
		if _, err := openSession(t, s, "pc1", time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := openSession(t, s, "pc1", time.Hour); err == nil {
		t.Fatal("приета е сесия над границата")
	}
	one.Close()
	eventually(t, "резултат от сесията", func() bool {
		for _, r := range results(s, "pc1") {
			if r.Action == proto.ActionSession && r.Status == proto.StatusOK && strings.Contains(r.Message, "байта") {
				return true
			}
		}
		return false
	})
	eventually(t, "място за нова сесия", func() bool {
		next, err := openSession(t, s, "pc1", time.Hour)
		if err == nil {
			next.echo(t, 10)
		}
		return err == nil
	})
	record, _ := os.ReadFile(filepath.Join(s.Dir, "machines", m.ID, "sessions.jsonl"))
	if !strings.Contains(string(record), `"opened"`) || !strings.Contains(string(record), `"closed"`) {
		t.Fatalf("непълна следа: %s", record)
	}
	if last := s.Last(m.ID); last == nil || last.Seq != seq {
		t.Fatal("сесията скрива последната задача", last)
	}
}

func TestSessionRefusals(t *testing.T) {
	s, addr := setup(t)
	stopHub := serve(t, s, addr)
	a := enroll(t, s, "pc1")
	stopHub()
	m, _ := s.Find("pc1")
	// Without a server nothing is stored for later.
	if _, err := openSession(t, s, "pc1", time.Hour); err == nil {
		t.Fatal("сесия без управление")
	}
	if left, _ := s.Pending(m.ID, 0); len(left) != 0 {
		t.Fatal("остана поръчка за сесия")
	}
	serve(t, s, addr)
	stop := start(t, a)
	machineOnline(t, s, "pc1")
	if _, err := openSession(t, s, "pc1", time.Minute); err == nil || !strings.Contains(err.Error(), "не приема") {
		t.Fatal("сесия при изключена настройка", err)
	}
	stop()

	a = again(a)
	allow(t, a, time.Minute)
	stop = start(t, a)
	eventually(t, "новата възможност", func() bool {
		st, _ := s.Status(m.ID)
		return slices.Contains(st.Report.Capabilities, proto.ActionSession)
	})
	if _, err := openSession(t, s, "pc1", time.Hour); err == nil || !strings.Contains(err.Error(), "до 1m0s") {
		t.Fatal("приета е по-дълга сесия", err)
	}
	os.Remove(a.SessionSocket)
	if _, err := openSession(t, s, "pc1", time.Minute); err == nil || !strings.Contains(err.Error(), "sshd") {
		t.Fatal("неясна причина", err)
	}
	stop()

	// The administrator leaves before the machine comes back.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	m, _ = s.Find("pc1")
	if _, _, err := open(t, s.Store).Admin.OpenSession(ctx, m, time.Minute, key(t, s, "operator")); err == nil {
		t.Fatal("сесия без машина")
	}
	eventually(t, "край на изоставената поръчка", func() bool { left, _ := s.Pending(m.ID, 0); return len(left) == 0 })
}

// again is the same machine in a new process.
func again(a *Agent) *Agent {
	return &Agent{Dir: a.Dir, Kind: a.Kind, SourceFile: a.SourceFile, Interval: a.Interval,
		SessionSocket: a.SessionSocket, SessionHostKey: a.SessionHostKey, SessionMax: a.SessionMax}
}

// A session that lost its number must not touch the order that has it.
func TestSessionSparesAnotherOrder(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	allow(t, a, time.Hour)
	m, _ := s.Find("pc1")
	seq, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, key(t, s, "operator"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	env, _ := proto.Sign(proto.DomainOrder, key(t, s, "operator"), proto.Order{
		V: 1, Machine: m.ID, Project: m.Project, Seq: seq, Created: now, Expires: now.Add(time.Minute), Action: proto.ActionSession,
	})
	if _, err := s.Store.OpenSession(context.Background(), env); err == nil {
		t.Fatal("номерът е ползван два пъти")
	}
	time.Sleep(300 * time.Millisecond)
	if left, _ := s.Pending(m.ID, 0); len(left) != 1 || left[0].Seq != seq {
		t.Fatal("чуждата поръчка е приключена", left)
	}
	// The number is taken only for this attempt, so the next one succeeds.
	start(t, a)
	machineOnline(t, s, "pc1")
	o, err := openSession(t, s, "pc1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	o.echo(t, 10)
}

// The hub alone cannot open a session, not even with a real order.
func TestSessionNeedsTheAdministrator(t *testing.T) {
	s, addr := setup(t)
	stopHub := serve(t, s, addr)
	a := enroll(t, s, "pc1")
	allow(t, a, time.Hour)
	start(t, a)
	machineOnline(t, s, "pc1")
	before, err := s.AddOrder("pc1", proto.ActionSession, 0, "", time.Hour, key(t, s, "operator"))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := s.Find("pc1")
	time.Sleep(3 * time.Second)
	if _, err := s.Result(m.ID, before); err == nil {
		t.Fatal("поръчка без чакащ администратор има отговор")
	}
	stopHub()
	serve(t, s, addr)
	eventually(t, "край на поръчката след рестарт", func() bool {
		r, err := s.Result(m.ID, before)
		return err == nil && r.Status == proto.StatusFailed
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.LastOrder >= before {
		t.Fatal("поръчка без чакащ администратор стигна до машината")
	}
	forged, _ := proto.Sign(proto.DomainOrder, key(t, s, "release"), proto.Order{
		V: 1, Machine: m.ID, Project: m.Project, Seq: before + 1, Created: time.Now(), Expires: time.Now().Add(time.Minute), Action: proto.ActionSession,
	})
	if _, err := a.checkTask(proto.Task{Seq: before + 1, Order: forged}, time.Now()); err == nil {
		t.Fatal("приета е поръчка без operator ключ")
	}
}

func TestSessionEnds(t *testing.T) {
	sessionCheck = 100 * time.Millisecond
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	host := allow(t, a, time.Hour)
	stop := start(t, a)
	machineOnline(t, s, "pc1")

	short, err := openSession(t, s, "pc1", 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	short.echo(t, 10)
	short.ended(t)

	cut, err := openSession(t, s, "pc1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	cut.ended(t)
	a = again(a)
	stop = start(t, a)
	eventually(t, "отговор за прекъснатата сесия", func() bool {
		all := results(s, "pc1")
		return len(all) > 0 && strings.Contains(all[len(all)-1].Message, "рестарт")
	})
	last, err := openSession(t, s, "pc1", time.Hour)
	if err != nil || last.host != host {
		t.Fatal("след рестарт", err)
	}
	last.echo(t, 10)
	if err := s.Revoke("pc1"); err != nil {
		t.Fatal(err)
	}
	last.ended(t)
	stop()
}
