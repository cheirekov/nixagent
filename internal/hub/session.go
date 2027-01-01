package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
	"github.com/cheirekov/nixagent/internal/stream"
)

// A support session has two halves. The administrator's half comes from the
// process that answers the registry, through a socket in the hub directory. The
// machine's half comes over its own TLS connection. The server joins them and
// sees only encrypted SSH.

const (
	sessionsPerMachine = 4
	sessionsAtOnce     = 32
	// longestSession only bounds the records here. The machine has its own limit.
	longestSession = 24 * time.Hour
	sessionLog     = 256 << 10
)

// Variables only so that tests need not wait.
var (
	sessionWait  = time.Minute
	sessionCheck = 5 * time.Second
)

type sessionID struct {
	machine string
	seq     uint64
}

// sessionLine is every message on the local socket before the bytes begin.
type sessionLine struct {
	Machine string    `json:"machine,omitempty"`
	Seq     uint64    `json:"seq,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	// Order is the hash of the signed order. The number alone may belong to an
	// order of another administrator.
	Order string `json:"order,omitempty"`
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

const (
	sessionWaiting   = "waiting"
	sessionConnected = "connected"
	sessionTaken     = "taken"
)

// half is the administrator's side, from its registration to the end. Whoever
// takes it sends exactly one message, the machine or a reason.
type half struct {
	id      sessionID
	order   string
	taken   bool
	machine chan machineHalf
	over    chan string
}

type machineHalf struct {
	conn stream.Conn
	key  []byte
	name string
}

type sessions struct {
	mu   sync.Mutex
	open map[sessionID]*half
}

func (s *sessions) add(h *half) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	same := 0
	for id := range s.open {
		if id.machine == h.id.machine {
			same++
		}
	}
	switch {
	case s.open[h.id] != nil:
		return errTaken
	case same >= sessionsPerMachine:
		return fmt.Errorf("машината вече има %d сесии", same)
	case len(s.open) >= sessionsAtOnce:
		return errors.New("управлението вече има твърде много сесии")
	}
	if s.open == nil {
		s.open = map[sessionID]*half{}
	}
	s.open[h.id] = h
	return nil
}

func (s *sessions) remove(id sessionID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, id)
}

func (s *sessions) take(id sessionID) *half {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.open[id]
	if h == nil || h.taken {
		return nil
	}
	h.taken = true
	return h
}

func (s *sessions) waiting(id sessionID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.open[id]
	return h != nil && !h.taken
}

// fail passes on what the machine answered instead of connecting.
func (s *sessions) fail(id sessionID, reason string) {
	if h := s.take(id); h != nil {
		h.over <- reason
	}
}

func (s Store) sessionSocket() string { return s.path("session.sock") }

// listenSessions opens the local socket, unless another server is using it.
func (s Store) listenSessions() (net.Listener, error) {
	name := s.sessionSocket()
	if c, err := net.DialTimeout("unix", name, time.Second); err == nil {
		c.Close()
		return nil, errors.New("друго управление вече работи с тази директория")
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", name)
	if err != nil {
		return nil, err
	}
	// The directory is closed to other users as well.
	if err := os.Chmod(name, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (s *Server) acceptSessions(ctx context.Context, l net.Listener) {
	defer context.AfterFunc(ctx, func() { l.Close() })()
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("сокетът за сесии: %v", err)
			time.Sleep(time.Second)
			continue
		}
		go s.await(ctx, c)
	}
}

func say(w io.Writer, l sessionLine) { _ = json.NewEncoder(w).Encode(l) }

// await owns the administrator's half until the end of the session.
func (s *Server) await(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	c := stream.Conn{Conn: raw, R: bufio.NewReader(raw)}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var ask sessionLine
	line, err := stream.Line(c.R, 4<<10)
	if err == nil {
		err = decodeLine(line, &ask)
	}
	left := time.Until(ask.Expires)
	if err != nil || ask.Machine == "" || ask.Seq == 0 || left <= 0 || left > longestSession {
		say(c, sessionLine{Error: "невалидна или изтекла заявка за сесия"})
		return
	}
	h := &half{id: sessionID{ask.Machine, ask.Seq}, order: ask.Order, machine: make(chan machineHalf, 1), over: make(chan string, 1)}
	if err := s.sessions.add(h); errors.Is(err, errTaken) {
		say(c, sessionLine{State: sessionTaken})
		return
	} else if err != nil {
		say(c, sessionLine{Error: err.Error()})
		return
	}
	defer s.sessions.remove(h.id)
	say(c, sessionLine{State: sessionWaiting})
	_ = c.SetDeadline(time.Time{})
	// Nothing is sent before the answer, so this returns when the other side
	// leaves or when the deadline below interrupts it.
	gone, idle := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(idle)
		if _, err := c.R.Peek(1); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			close(gone)
		}
	}()
	timeout := time.NewTimer(min(left, sessionWait))
	defer timeout.Stop()
	var machine machineHalf
	reason, settled := "", false
	select {
	case machine = <-h.machine:
		settled = true
	case reason = <-h.over:
		settled = true
	case <-gone:
		reason = "прекъсната, преди машината да се свърже"
	case <-timeout.C:
		reason = "машината не се свърза навреме"
	case <-ctx.Done():
		reason = "управлението спира"
	}
	if !settled && s.sessions.take(h.id) == nil {
		// Somebody took it at the same moment and sends one message.
		select {
		case machine = <-h.machine:
		case reason = <-h.over:
		}
	}
	if machine.key == nil {
		s.Store.abandon(h.id, h.order, "refused", reason)
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		say(c, sessionLine{Error: reason})
		return
	}
	_ = c.SetReadDeadline(time.Unix(1, 0))
	<-idle
	_ = c.SetReadDeadline(time.Time{})
	s.carry(ctx, h.id, c, machine, ask.Expires)
}

// session gives the machine's connection to the administrator who waits for it.
func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	key, m, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	seq, err := strconv.ParseUint(r.URL.Query().Get("seq"), 10, 64)
	if err != nil || r.Header.Get("Upgrade") != proto.SessionProtocol || r.ProtoMajor != 1 {
		http.Error(w, "неразбираема заявка", http.StatusBadRequest)
		return
	}
	h := s.sessions.take(sessionID{m.ID, seq})
	if h == nil {
		http.Error(w, "никой не чака тази сесия", http.StatusConflict)
		return
	}
	raw, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		h.over <- "връзката с машината не може да се ползва"
		return
	}
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(raw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", proto.SessionProtocol); err != nil {
		raw.Close()
		h.over <- "връзката с машината прекъсна"
		return
	}
	_ = raw.SetDeadline(time.Time{})
	h.machine <- machineHalf{stream.Conn{Conn: raw, R: buf.Reader}, key, m.Ref()}
}

func (s *Server) carry(ctx context.Context, id sessionID, admin stream.Conn, m machineHalf, expires time.Time) {
	defer m.conn.Close()
	// The machine keeps the exact time. This only cleans up after it.
	ctx, cancel := context.WithTimeout(ctx, time.Until(expires)+time.Minute)
	defer cancel()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(sessionCheck):
			}
			if cur, ok := s.lookup(m.key); !ok || cur.ID != id.machine || !bytes.Equal(cur.Key, m.key) {
				log.Printf("%s: сесия %d спира, достъпът е отнет", m.name, id.seq)
				cancel()
				return
			}
		}
	}()
	began := time.Now()
	s.Store.logSession(id, sessionEvent{Event: "opened"})
	log.Printf("%s: сесия %d е отворена", m.name, id.seq)
	say(admin, sessionLine{State: sessionConnected})
	in, out := stream.Join(ctx, admin, m.conn)
	s.Store.logSession(id, sessionEvent{Event: "closed", ToMachine: in, FromMachine: out})
	log.Printf("%s: сесия %d е затворена след %s, към машината %d и от нея %d байта", m.name, id.seq, time.Since(began).Round(time.Second), in, out)
}

// sessionEvent is the hub's own record. The answer of the machine is a result.
type sessionEvent struct {
	Time        time.Time `json:"time"`
	Seq         uint64    `json:"seq"`
	Event       string    `json:"event"`
	Reason      string    `json:"reason,omitempty"`
	ToMachine   int64     `json:"to_machine,omitempty"`
	FromMachine int64     `json:"from_machine,omitempty"`
}

func (s Store) logSession(id sessionID, e sessionEvent) {
	e.Time, e.Seq = time.Now().UTC(), id.seq
	unlock, err := s.Lock()
	if err == nil {
		err = appendLine(s.machine(id.machine, "sessions.jsonl"), sessionLog, e)
		unlock()
	}
	if err != nil {
		log.Printf("сесия %d не е записана: %v", id.seq, err)
	}
}

// abandon answers an order that no machine will carry out. An answer that the
// machine has already given stays.
func (s Store) abandon(id sessionID, order, event, reason string) {
	var t proto.Task
	if files.ReadJSON(s.machine(id.machine, "orders", seqFile(id.seq)), &t) != nil || payloadHash(t.Order) != order {
		return // This order was never stored. Its number may belong to another one.
	}
	s.logSession(id, sessionEvent{Event: event, Reason: reason})
	if _, err := s.Result(id.machine, id.seq); err == nil {
		return
	}
	if err := s.AddResult(id.machine, proto.Result{Seq: id.seq, Status: proto.StatusFailed, Message: reason, Time: time.Now().UTC()}); err != nil {
		log.Printf("сесия %d не е приключена: %v", id.seq, err)
	}
}

func payloadHash(env proto.Envelope) string { return hashSecret(string(env.Payload)) }

func isSession(t proto.Task) bool {
	var o proto.Order
	return proto.DecodeStrict(t.Order.Payload, &o) == nil && o.Action == proto.ActionSession
}

// deliverable leaves out the sessions that nobody waits for any more or that
// this machine does not accept.
func (s *Server) deliverable(id string, able []string, tasks []proto.Task) []proto.Task {
	out := []proto.Task{}
	for _, t := range tasks {
		at := sessionID{id, t.Seq}
		if isSession(t) && !slices.Contains(able, proto.ActionSession) {
			s.sessions.fail(at, "машината не приема сервизни сесии")
			continue
		}
		if !isSession(t) || s.sessions.waiting(at) {
			out = append(out, t)
		}
	}
	return out
}

// closeSessions answers what a previous server has left open. Nobody can wait
// for it, because a new server has just started.
func (s Store) closeSessions() error {
	all, err := s.Machines()
	if err != nil {
		return err
	}
	for _, m := range all {
		tasks, err := s.Pending(m.ID, 0)
		if err != nil {
			return err
		}
		for _, t := range tasks {
			if isSession(t) {
				s.abandon(sessionID{m.ID, t.Seq}, payloadHash(t.Order), "interrupted", "прекъсната от рестарт на управлението")
			}
		}
	}
	return nil
}

// OpenSession registers with the running server, stores the order and waits for
// the machine. The server hears first, so the machine cannot come too early and
// nothing is stored when no server is running.
func (s Store) OpenSession(ctx context.Context, env proto.Envelope) (io.ReadWriteCloser, error) {
	var o proto.Order
	if err := proto.DecodeStrict(env.Payload, &o); err != nil {
		return nil, err
	}
	if o.Action != proto.ActionSession {
		return nil, errors.New("поръчката не е за сесия")
	}
	raw, err := net.DialTimeout("unix", s.sessionSocket(), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("управлението не работи или е по-старо: %w", err)
	}
	c := stream.Conn{Conn: raw, R: bufio.NewReader(raw)}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	fail := func(err error) (io.ReadWriteCloser, error) {
		stop()
		raw.Close()
		return nil, err
	}
	expect := func(state string) error {
		_ = c.SetReadDeadline(time.Now().Add(sessionWait + 15*time.Second))
		line, err := stream.Line(c.R, 4<<10)
		if err != nil {
			return fmt.Errorf("управлението прекъсна: %w", err)
		}
		var l sessionLine
		if err := decodeLine(line, &l); err != nil {
			return err
		}
		if l.Error != "" {
			return errors.New(l.Error)
		}
		if l.State == sessionTaken {
			return errTaken
		}
		if l.State != state {
			return errors.New("неочакван отговор от управлението")
		}
		return c.SetReadDeadline(time.Time{})
	}
	say(c, sessionLine{Machine: o.Machine, Seq: o.Seq, Expires: o.Expires, Order: payloadHash(env)})
	if err := expect(sessionWaiting); err != nil {
		return fail(err)
	}
	if err := s.PutOrder(env); err != nil {
		return fail(err)
	}
	if err := expect(sessionConnected); err != nil {
		return fail(err)
	}
	if !stop() {
		return fail(ctx.Err())
	}
	return c, nil
}

// appendLine adds one record and keeps one older file.
func appendLine(name string, limit int64, v any) error {
	if fi, err := os.Stat(name); err == nil && fi.Size() > limit {
		if err := os.Rename(name, name+".1"); err != nil {
			return err
		}
	}
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}
