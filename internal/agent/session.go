package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/pin"
	"github.com/cheirekov/nixagent/internal/proto"
	"github.com/cheirekov/nixagent/internal/stream"
)

// maxSessions is also the limit of the socket in the NixOS module.
const maxSessions = 4

// sessionBuffer bounds what a fast transfer holds in the kernel, which counts
// toward the memory of the agent.
const sessionBuffer = 256 << 10

// sessionCheck is how soon a session ends when its order is no longer valid. A
// variable only so that tests need not wait.
var sessionCheck = 5 * time.Second

// admitSession takes an accepted order out of the ordinary queue, so that a
// session neither waits for a download nor holds back an update. The caller
// holds the lock and saves the state.
func (a *Agent) admitSession(q queued) error {
	if len(a.state.Sessions) >= maxSessions {
		return fmt.Errorf("вече има %d отворени сесии", maxSessions)
	}
	a.state.Sessions = append(a.state.Sessions[:len(a.state.Sessions):len(a.state.Sessions)], q)
	return nil
}

// forgetSessions answers for the sessions that the previous process had open.
func (a *Agent) forgetSessions() error {
	if len(a.state.Sessions) == 0 {
		return nil
	}
	for _, q := range a.state.Sessions {
		a.state.Results = append(a.state.Results, proto.Result{
			Seq: q.Order.Seq, Action: q.Order.Action, Status: proto.StatusFailed, Message: "прекъсната от рестарт на агента", Time: a.now().UTC(),
		})
	}
	a.state.Sessions = nil
	return a.save()
}

// serveSessions returns when all its sessions have ended.
func (a *Agent) serveSessions(ctx context.Context) {
	var open sync.WaitGroup
	defer open.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-a.sessions:
			open.Add(1)
			go func() { defer open.Done(); a.session(ctx, q) }()
		}
	}
}

func (a *Agent) session(ctx context.Context, q queued) {
	log.Printf("сесия %d: отваря се", q.Order.Seq)
	message, err := a.carry(ctx, q)
	if ctx.Err() != nil {
		return // The next process answers for it.
	}
	r := proto.Result{Seq: q.Order.Seq, Action: q.Order.Action, Status: proto.StatusOK, Message: message}
	if err != nil {
		r.Status, r.Message = proto.StatusFailed, err.Error()
	}
	log.Printf("сесия %d: %s %s", r.Seq, r.Status, r.Message)
	for !a.recordSession(r) {
		if !sleep(ctx, 5*time.Second) {
			return
		}
	}
	signal(a.wake)
}

func (a *Agent) recordSession(r proto.Result) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.Time = a.now().UTC()
	next := a.state
	next.Sessions = nil
	for _, q := range a.state.Sessions {
		if q.Order.Seq != r.Seq {
			next.Sessions = append(next.Sessions, q)
		}
	}
	next.Results = append(append([]proto.Result{}, a.state.Results...), r)
	if err := files.WriteJSON(a.path("state.json"), next); err != nil {
		log.Printf("краят на сесията не е записан, ще опитам пак: %v", err)
		return false
	}
	a.state = next
	return true
}

// carry passes bytes between the hub and the local socket. It can reach nothing
// else, and what it carries is encrypted for the administrator.
func (a *Agent) carry(ctx context.Context, q queued) (string, error) {
	a.mu.Lock()
	machine, trust, left := a.state.Machine, a.state.Trust, q.Order.Expires.Sub(a.now())
	addr := trust.Addrs[a.addr%len(trust.Addrs)]
	a.mu.Unlock()
	// Counted separately from the clock, which may change meanwhile.
	ctx, cancel := context.WithTimeout(ctx, min(left, a.SessionMax))
	defer cancel()

	data, err := os.ReadFile(a.SessionHostKey)
	if err != nil {
		return "", fmt.Errorf("SSH ключът на машината: %w", err)
	}
	key, err := files.ReadKey(a.path("agent.key"))
	if err != nil {
		return "", err
	}
	parts := strings.Fields(string(data))
	hello, err := proto.SignSession(key, machine, strings.Join(parts[:min(2, len(parts))], " "), q.Task.Order)
	if err != nil {
		return "", err
	}
	// The local side first. Its failure can still be explained to the administrator.
	local, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", a.SessionSocket)
	if err != nil {
		return "", fmt.Errorf("сервизният sshd не отговаря: %w", err)
	}
	defer local.Close()
	conf, err := pin.Client(key, trust.Hub)
	if err != nil {
		return "", err
	}
	remote, err := dialSession(ctx, conf, addr, q.Order.Seq)
	if err != nil {
		return "", fmt.Errorf("%s: %w", addr, err)
	}
	defer remote.Close()
	if _, err := remote.Write(append(hello, '\n')); err != nil {
		return "", err
	}
	began, checked := time.Now(), make(chan struct{})
	go func() {
		defer close(checked)
		// Also notices a new operator key.
		for sleep(ctx, sessionCheck) {
			if _, err := a.recheck(q.Task); err != nil {
				log.Printf("сесия %d спира: %v", q.Order.Seq, err)
				cancel()
			}
		}
	}()
	in, out := stream.Join(ctx, remote, local)
	why := ""
	if ctx.Err() != nil {
		why = ", спряна от машината"
	}
	cancel()
	<-checked
	return fmt.Sprintf("продължи %s, получени %d и изпратени %d байта%s", time.Since(began).Round(time.Second), in, out, why), nil
}

// dialSession opens a connection of its own, so a busy session does not stand in
// front of the reports.
func dialSession(ctx context.Context, conf *tls.Config, addr string, seq uint64) (stream.Conn, error) {
	raw, err := (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return stream.Conn{}, err
	}
	if t, ok := raw.(*net.TCPConn); ok {
		_ = t.SetReadBuffer(sessionBuffer)
		_ = t.SetWriteBuffer(sessionBuffer)
	}
	c := stream.Conn{Conn: tls.Client(raw, conf)}
	c.R = bufio.NewReader(c.Conn)
	fail := func(err error) (stream.Conn, error) {
		c.Close()
		return stream.Conn{}, err
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	defer context.AfterFunc(ctx, func() { raw.Close() })()
	if _, err := fmt.Fprintf(c, "GET /v1/session?seq=%d HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", seq, addr, proto.SessionProtocol); err != nil {
		return fail(err)
	}
	res, err := http.ReadResponse(c.R, nil)
	if err != nil {
		return fail(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Upgrade") != proto.SessionProtocol {
		text, _ := io.ReadAll(io.LimitReader(res.Body, 1<<10))
		if len(text) == 0 {
			return fail(errors.New("управлението не поддържа сесии"))
		}
		return fail(fmt.Errorf("управлението отказа: %s", monitor.Printable(strings.TrimSpace(string(text)))))
	}
	return c, c.SetDeadline(time.Time{})
}
