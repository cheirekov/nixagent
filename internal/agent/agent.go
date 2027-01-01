// Package agent runs on every managed machine.
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/pin"
	"github.com/cheirekov/nixagent/internal/proto"
)

type queued struct {
	Task  proto.Task  `json:"task"`
	Order proto.Order `json:"order"`
}

type State struct {
	V           int         `json:"v"`
	Machine     string      `json:"machine"`
	Name        string      `json:"name"`
	Project     string      `json:"project"`
	Trust       proto.Trust `json:"trust"`
	LastOrder   uint64      `json:"last_order"`
	LastRelease uint64      `json:"last_release"`
	// TimeFloor is the newest time signed by the administrator. Clock is the
	// time as of the last answer of the hub.
	TimeFloor     time.Time      `json:"time_floor"`
	Clock         time.Time      `json:"clock"`
	Queue         []queued       `json:"queue"`
	Results       []proto.Result `json:"results"`
	Staged        string         `json:"staged"`
	StagedRelease uint64         `json:"staged_release"`
	// Invite names the invitation used last, without its secret.
	Invite string `json:"invite,omitempty"`
	// Sessions are open now. After a restart they are only answered for.
	Sessions []queued `json:"sessions,omitempty"`
	// TrustChain keeps the signed changes since enrolment for the executor.
	TrustChain []proto.Envelope `json:"trust_chain,omitempty"`
}

type Agent struct {
	MonitorSocket string
	// ExecutorSocket and ExecutorDir lead to the root part. The agent only reads the directory.
	ExecutorSocket string
	ExecutorDir    string
	// AgentDir is where the executor finds the agent's signs of life.
	AgentDir string
	// HardwareID replaces Hardware, which only root can read.
	HardwareID string
	// Resume repeats an enrolment whose root part was interrupted.
	Resume    bool
	Notices   []string
	PeersFile string
	Network   string
	Peers     []string
	Inventory bool
	// Connections allows the administrator to see who this machine talks to.
	Connections bool
	// SessionSocket leads to the separate sshd. Empty means no support sessions.
	SessionSocket  string
	SessionHostKey string
	SessionMax     time.Duration
	sessions       chan queued
	inventory      inventoryState

	notice      proto.Notice
	previous    []string
	retryNotice time.Time
	contacted   chan struct{}

	Dir        string
	Kind       string
	SourceFile string
	Interval   time.Duration
	// ConfirmLocal keeps an update that is healthy locally even when the
	// administrator cannot be reached afterwards.
	ConfirmLocal bool
	// Mode is the limit set by the machine's own configuration.
	Mode string

	mu       sync.Mutex
	state    State
	activity string
	wake     chan struct{}
	work     chan struct{}
	addr     int
	// heard is when the hub last told the time, by our own count.
	heard      time.Time
	synced     bool
	savedClock time.Time
	contact    time.Time
	started    time.Time
}

const (
	ModeReport = "report"
	ModeStage  = "stage"
	ModeApply  = "apply"
)

func (a *Agent) path(name string) string { return filepath.Join(a.Dir, name) }

func (a *Agent) capabilities() []string {
	out := []string{proto.ActionConfig, proto.ActionProcesses}
	if a.Connections {
		out = append(out, proto.ActionConnections)
	}
	if a.SessionSocket != "" {
		out = append(out, proto.ActionSession)
	}
	if a.Mode == ModeStage || a.Mode == ModeApply {
		out = append(out, proto.ActionStage)
	}
	if a.Mode == ModeApply && a.Kind == proto.KindNixOS {
		out = append(out, proto.ActionApply)
	}
	return out
}

func (a *Agent) save() error { return files.WriteJSON(a.path("state.json"), a.state) }

// Hardware is a hint that helps the administrator recognize a machine again. It proves nothing.
func Hardware() string {
	for _, f := range []string{"product_uuid", "board_serial", "product_serial"} {
		v := strings.ToLower(strings.TrimSpace(monitor.FirstLine("/sys/class/dmi/id/" + f)))
		switch {
		case len(v) < 6, strings.Trim(v, "0-") == "", strings.Trim(v, "f-") == "",
			strings.Contains(v, "o.e.m"), strings.Contains(v, "default"), strings.Contains(v, "unknown"),
			strings.HasPrefix(v, "03000200-0400-0500"):
			continue
		}
		sum := sha256.Sum256([]byte("nixagent/hardware/" + f + "\x00" + v))
		return hex.EncodeToString(sum[:])
	}
	return ""
}

func (a *Agent) client(key string, trust proto.Trust, timeout time.Duration) (*http.Client, error) {
	k, err := files.ReadKey(key)
	if err != nil {
		return nil, err
	}
	conf, err := pin.Client(k, trust.Hub)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: conf, TLSHandshakeTimeout: 15 * time.Second,
			DialContext:     (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			IdleConnTimeout: 2 * time.Minute, MaxIdleConns: 1,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func post(ctx context.Context, c *http.Client, addr, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("управлението отказа: %s", strings.TrimSpace(string(data)))
	}
	return json.Unmarshal(data, out)
}

func inviteID(i proto.Invite) string {
	sum := sha256.Sum256([]byte("nixagent/invite\x00" + i.Machine + "\x00" + i.Secret))
	return hex.EncodeToString(sum[:])
}

// Enroll binds a new local key to the identity named in the invitation.
func (a *Agent) Enroll(ctx context.Context, invite proto.Invite) error {
	if err := os.MkdirAll(a.Dir, 0o700); err != nil {
		return err
	}
	// A running agent holds this lock and would overwrite the new identity.
	unlock, err := files.TryLock(a.path("run.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	// The previous key keeps working until the hub accepts the new one.
	next := a.path("agent.key.new")
	if a.Resume {
		var st State
		_, missing := os.Stat(next)
		if files.ReadJSON(a.path("state.json"), &st) == nil && st.Invite == inviteID(invite) && errors.Is(missing, os.ErrNotExist) {
			key, err := os.ReadFile(a.path("agent.key"))
			if err != nil {
				return err
			}
			if err := files.Write(next, key); err != nil {
				return err
			}
		}
	}
	if _, err := files.EnsureKey(next); err != nil {
		return err
	}
	c, err := a.client(next, invite.Trust, 30*time.Second)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	hardware := a.HardwareID
	if hardware == "" {
		hardware = Hardware()
	}
	req := proto.EnrollRequest{V: proto.Version, Machine: invite.Machine, Secret: invite.Secret, Hardware: hardware, Hostname: host}
	var res proto.EnrollResponse
	var last error
	for _, addr := range invite.Trust.Addrs {
		if last = post(ctx, c, addr, "/v1/enroll", req, &res); last == nil {
			break
		}
		last = fmt.Errorf("%s: %w", addr, last)
	}
	if last != nil {
		return last
	}
	st := State{
		V: 1, Machine: invite.Machine, Name: invite.Name, Project: invite.Project, Trust: invite.Trust,
		LastOrder: invite.MinOrder, LastRelease: invite.MinRelease, TimeFloor: res.Time, Invite: inviteID(invite),
	}
	key, err := os.ReadFile(next)
	if err != nil {
		return err
	}
	if err := files.Write(a.path("agent.key"), key); err != nil {
		return err
	}
	if err := files.WriteJSON(a.path("state.json"), st); err != nil {
		return err
	}
	// Until here an interrupted enrolment can be repeated with the same key.
	return os.Remove(next)
}

func (a *Agent) Load() error {
	if err := files.ReadJSON(a.path("state.json"), &a.state); err != nil {
		return err
	}
	if a.state.V != 1 {
		return fmt.Errorf("state.json е от по-нова версия (%d)", a.state.V)
	}
	return nil
}

func (a *Agent) trust() proto.Trust {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state.Trust
}

func (a *Agent) Run(ctx context.Context) error {
	a.started = time.Now()
	a.wake, a.work = make(chan struct{}, 1), make(chan struct{}, 1)
	for waiting := false; ; waiting = true {
		err := a.Load()
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if !waiting {
			log.Print("машината още не е регистрирана, чакам nixagent enroll")
		}
		if !sleep(ctx, 5*time.Second) {
			return nil
		}
	}
	unlock, err := files.TryLock(a.path("run.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	// The enrolment may have finished between the first read and the lock.
	if err := a.Load(); err != nil {
		return err
	}
	// Left behind by an enrolment that was interrupted at its very end.
	if used, err := os.ReadFile(a.path("agent.key")); err == nil {
		if spare, err := os.ReadFile(a.path("agent.key.new")); err == nil && bytes.Equal(used, spare) {
			_ = os.Remove(a.path("agent.key.new"))
		}
	}
	if err := a.loadNotice(); err != nil {
		log.Printf("известието не може да се прочете: %v", err)
	}
	a.writePeers()
	if err := a.forgetSessions(); err != nil {
		log.Printf("прекъснатите сесии не са записани: %v", err)
	}
	a.sessions = make(chan queued, maxSessions)
	pinned := a.state.Trust.Hub
	c, err := a.client(a.path("agent.key"), a.state.Trust, 60*time.Second)
	if err != nil {
		return err
	}
	log.Printf("%s (%s), версия %s", a.state.Name, a.state.Machine, AgentVersion)
	// An interrupted update is finished from the local journal, with or without a connection.
	if err := a.recoverApply(ctx); err != nil {
		log.Printf("прекъснатото обновяване не може да продължи: %v", err)
	}
	a.contacted = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); a.watchNotices(ctx) }()
	defer func() { cancel(); <-stopped }()
	go a.pulse(ctx)
	go a.worker(ctx)
	carried := make(chan struct{})
	go func() { defer close(carried); a.serveSessions(ctx) }()
	defer func() { cancel(); <-carried }()
	failures := 0
	var lastReport time.Time
	for ctx.Err() == nil {
		a.importTrust()
		trust := a.trust()
		if !bytes.Equal(trust.Hub, pinned) {
			pinned = trust.Hub
			if c, err = a.client(a.path("agent.key"), trust, 60*time.Second); err != nil {
				return err
			}
		}
		// The first request returns at once so that a restarted agent is seen immediately.
		wait := 0
		if time.Since(lastReport) < a.Interval {
			wait = int(a.Interval.Seconds())
		}
		asked := time.Now()
		err := a.poll(ctx, c, wait)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errWoken) {
			lastReport = time.Time{}
			continue
		}
		if err == nil {
			if failures > 0 {
				log.Print("връзката с управлението е възстановена")
			}
			failures, lastReport = 0, time.Now()
			a.mu.Lock()
			a.contact = asked
			a.mu.Unlock()
			signal(a.contacted)
			continue
		}
		if failures == 0 {
			log.Printf("няма връзка с управлението: %v", err)
		}
		failures++
		a.mu.Lock()
		a.addr++
		a.mu.Unlock()
		// Every address gets a quick try, then the pace drops while the administrator is away.
		pause := time.Second
		if failures >= len(trust.Addrs) {
			pause = a.Interval/2 + time.Duration(rand.Int63n(int64(a.Interval)))
		}
		sleep(ctx, pause)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
