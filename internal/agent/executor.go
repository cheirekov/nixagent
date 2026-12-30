package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// The executor is the only part that runs as root. It trusts nothing from the
// agent: it keeps its own copy of the trusted keys, its own counters and the
// journal in a directory the agent can only read.

const maxRequest = 1 << 20

type executorRequest struct {
	V int `json:"v"`
	// Task is missing when the agent only asks to finish an interrupted update.
	Task *proto.Task `json:"task,omitempty"`
	// Trust holds signed changes the executor may have missed, oldest first.
	Trust []proto.Envelope `json:"trust,omitempty"`
}

type executorReply struct {
	V int `json:"v"`
	// Busy means that an update or another request is still running.
	Busy  bool   `json:"busy,omitempty"`
	Error string `json:"error,omitempty"`
}

// Variables only so that tests need neither systemd nor a Nix store.
var (
	launch    = (*Agent).startWorker
	pinSystem = (*Agent).pin
	running   = func() bool { return unitActive(applyUnit) }
)

func (j journal) interrupted() bool {
	return j.Phase != "" && j.Phase != phaseNew && j.Phase != phaseDone
}

func readJournal(path string) (journal, error) {
	var j journal
	err := files.ReadJSON(path, &j)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return j, err
}

// ServeExecutor answers one request on a connected socket. A refusal is an
// answer, so it does not leave a failed unit behind.
func (a *Agent) ServeExecutor(ctx context.Context, in io.Reader, out io.Writer) error {
	reply := executorReply{V: proto.Version}
	data, err := io.ReadAll(io.LimitReader(in, maxRequest+1))
	if err != nil {
		return err
	}
	var req executorRequest
	switch {
	case len(data) > maxRequest:
		err = errors.New("твърде голяма заявка към изпълнителя")
	default:
		err = proto.DecodeStrict(data, &req)
	}
	if err == nil && req.V != proto.Version {
		err = errors.New("неподдържана версия на заявката към изпълнителя")
	}
	if err == nil {
		reply.Busy, err = a.handle(ctx, req)
	}
	if err != nil {
		reply.Error = err.Error()
		log.Printf("отказана заявка: %v", err)
	}
	return json.NewEncoder(out).Encode(reply)
}

func (a *Agent) handle(ctx context.Context, req executorRequest) (busy bool, err error) {
	// The worker holds the same lock from start to end.
	unlock, err := files.TryLock(a.path("apply.lock"))
	if errors.Is(err, files.ErrLocked) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer unlock()
	if running() {
		return true, nil
	}
	file := a.path("apply.json")
	j, err := readJournal(file)
	if err != nil {
		return false, err
	}
	// Finishing what was already allowed needs no new permission.
	if j.interrupted() {
		return true, launch(a)
	}
	if req.Task == nil {
		return false, nil
	}
	if err := a.Load(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, errors.New("изпълнителят няма доверени ключове, регистрирайте машината с нова покана")
		}
		return false, err
	}
	for _, env := range req.Trust {
		if _, err := a.openTrust(env); err != nil {
			continue
		}
		if err := a.adoptTrust(env); err != nil {
			return false, err
		}
	}
	// The agent could lie about the administrator's clock, so only ours counts.
	now := time.Now()
	o, r, err := a.verify(*req.Task, a.state.Trust, now)
	if err != nil {
		if j.Phase == phaseNew && j.Seq == req.Task.Seq {
			// Nothing has changed yet, so this update is over.
			j.Phase, j.Reason = phaseDone, err.Error()
			err = errors.Join(err, files.WriteMode(file, encode(j), 0o640))
		}
		return false, err
	}
	switch {
	case o.Action != proto.ActionApply:
		return false, errors.New("изпълнителят само прилага")
	case o.Created.After(now.Add(10 * time.Minute)), now.Before(a.state.TimeFloor.Add(-10 * time.Minute)):
		return false, errors.New("часовникът на машината е назад")
	case j.Seq == o.Seq && j.New != r.Path:
		return false, errors.New("поръчката не съвпада с дневника")
	case j.Seq == o.Seq && j.Phase == phaseDone:
		return false, nil
	case j.Seq == o.Seq:
		return false, launch(a)
	case o.Seq <= a.state.LastOrder:
		return false, errors.New("поръчката вече е изпълнявана или е стара")
	case r.Seq < a.state.LastRelease:
		return false, errors.New("изданието е по-старо от вече прието")
	case j.Broken && j.BootID == bootID() && resolve(currentLink) == j.Left:
		return false, errors.New("предишното връщане е непълно, първо рестартирайте машината или активирайте система на място")
	}
	// The order is spent before anything else happens. A crash from here on
	// needs a new order and never runs the same one twice.
	next := a.state
	next.LastOrder, next.LastRelease = o.Seq, r.Seq
	if o.Created.After(next.TimeFloor) {
		next.TimeFloor = o.Created
	}
	if err := files.WriteJSON(a.path("state.json"), next); err != nil {
		return false, err
	}
	a.state = next
	if err := checkBase(o.Base); err != nil {
		return false, err
	}
	if err := pinSystem(a, ctx, r); err != nil {
		return false, err
	}
	j = journal{Seq: o.Seq, Phase: phaseNew, Base: o.Base, New: r.Path}
	if err := files.WriteMode(file, encode(j), 0o640); err != nil {
		return false, err
	}
	return false, launch(a)
}

func encode(j journal) []byte {
	data, _ := json.MarshalIndent(j, "", "  ")
	return append(data, '\n')
}

// pin protects the downloaded system from garbage collection and compares its
// content with the signed digest. It downloads nothing.
func (a *Agent) pin(ctx context.Context, r proto.Release) error {
	if err := checkHost(r); err != nil {
		return err
	}
	if err := os.MkdirAll(a.path("gcroots"), 0o700); err != nil {
		return err
	}
	root := a.path("gcroots/new")
	if out, err := run(ctx, "nix-store", "--realise", r.Path, "--add-root", root,
		"--option", "substitute", "false", "--option", "max-jobs", "0", "--option", "builders", ""); err != nil {
		return fmt.Errorf("системата не е свалена: %w: %s", err, tail(out))
	}
	digest, err := proto.ClosureDigest(ctx, r.Path)
	if err != nil {
		return err
	}
	if digest != r.Digest {
		os.Remove(root)
		return errors.New("съдържанието се различава от одобреното, изданието няма да се ползва")
	}
	if _, err := os.Stat(filepath.Join(r.Path, "bin/switch-to-configuration")); err != nil {
		return errors.New("това не е NixOS система")
	}
	return nil
}

// Anchor stores what the executor believes. Only root calls it, with an
// invitation that root was given. The returned function puts it in force.
func (a *Agent) Anchor(invite proto.Invite) (commit func() error, undo func(), err error) {
	unlock, err := files.TryLock(a.path("apply.lock"))
	if err != nil {
		return nil, nil, err
	}
	j, err := readJournal(a.path("apply.json"))
	if err == nil && (j.interrupted() || running()) {
		err = errors.New("има незавършено обновяване")
	}
	st := State{
		V: 1, Machine: invite.Machine, Name: invite.Name, Project: invite.Project, Trust: invite.Trust,
		LastOrder: invite.MinOrder, LastRelease: invite.MinRelease,
	}
	// An old invitation must never bring back spent orders or replaced keys.
	same := false
	if err == nil {
		switch lerr := a.Load(); {
		case lerr == nil:
			if same = a.state.Machine == st.Machine; same {
				st.LastOrder = max(st.LastOrder, a.state.LastOrder)
				st.LastRelease = max(st.LastRelease, a.state.LastRelease)
				st.TimeFloor = a.state.TimeFloor
				if bytes.Equal(a.state.Trust.Recovery, st.Trust.Recovery) && a.state.Trust.Seq > st.Trust.Seq {
					st.Trust = a.state.Trust
				}
			}
		case !errors.Is(lerr, os.ErrNotExist):
			err = lerr
		}
	}
	if err != nil {
		unlock()
		return nil, nil, err
	}
	commit = func() error {
		defer unlock()
		// Another administrator may count from the same numbers again.
		if !same && !j.Broken {
			if err := os.Remove(a.path("apply.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return files.WriteJSON(a.path("state.json"), st)
	}
	return commit, unlock, nil
}

// Recover continues an interrupted update without the agent.
func (a *Agent) Recover(ctx context.Context) error {
	_, err := a.handle(ctx, executorRequest{V: proto.Version})
	return err
}

// ImportTrust lets root hand a signed trust document straight to the executor,
// so that a compromised agent cannot hide a replaced key.
func (a *Agent) ImportTrust(env proto.Envelope) error {
	unlock, err := files.Lock(a.path("apply.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	if err := a.Load(); err != nil {
		return err
	}
	var t proto.Trust
	if proto.Open(proto.DomainTrust, a.state.Trust.Recovery, env, &t) == nil && t.Seq == a.state.Trust.Seq {
		return nil
	}
	return a.adoptTrust(env)
}

// request is the agent's side of the local socket.
func (a *Agent) request(ctx context.Context, task *proto.Task) (executorReply, error) {
	var reply executorReply
	ctx, cancel := context.WithTimeout(ctx, 31*time.Minute)
	defer cancel()
	a.mu.Lock()
	req := executorRequest{V: proto.Version, Task: task, Trust: a.state.TrustChain}
	a.mu.Unlock()
	data, err := json.Marshal(req)
	if err != nil {
		return reply, err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", a.ExecutorSocket)
	if err != nil {
		return reply, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if _, err := c.Write(data); err != nil {
		return reply, err
	}
	if err := c.(*net.UnixConn).CloseWrite(); err != nil {
		return reply, err
	}
	data, err = io.ReadAll(io.LimitReader(c, 64<<10))
	if err != nil {
		return reply, err
	}
	return reply, proto.DecodeStrict(data, &reply)
}
