package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
	"github.com/cheirekov/nixagent/internal/stream"
)

// Remote is a registry behind a process, usually ssh. The other side may be
// compromised, so its text is cleaned and its names are checked before use.
type Remote struct {
	ctx   context.Context
	cmd   *exec.Cmd
	in    io.WriteCloser
	out   io.Closer
	lines *bufio.Reader

	mu    sync.Mutex
	fault error
	// grace is how long an answer may take after an interruption, so that a
	// command can still tell the machine to stop.
	grace time.Duration
	// limit is how long a registry with a working connection may stay silent.
	limit time.Duration
	// Skew is how far the clock of the registry is ahead of this one.
	Skew time.Duration
}

// StartRemote starts the process. Nothing is asked before Open.
func StartRemote(cmd *exec.Cmd, messages io.Writer) (*Remote, error) {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = &cleanLines{to: messages}
	// A shared ssh connection may keep the pipe open after the command ends.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	r := &Remote{ctx: context.Background(), cmd: cmd, in: in, out: out, lines: bufio.NewReaderSize(out, 64<<10), limit: 5 * time.Minute}
	return r, nil
}

// Open waits for the login and compares versions.
func (r *Remote) Open(ctx context.Context) error {
	r.ctx = ctx
	h, err := ask[hello](r, request{Action: "hello"})
	if err != nil {
		return err
	}
	if h.V != registryVersion {
		return fmt.Errorf("регистърът е с версия %d на връзката, тук е %d, обновете nixagentctl на двете места", h.V, registryVersion)
	}
	// Before this a person may have been typing a PIN.
	r.Skew, r.grace, r.limit = time.Until(h.Time), 5*time.Second, 2*time.Minute
	return nil
}

// Close ends the process.
func (r *Remote) Close() {
	r.in.Close()
	stop := time.AfterFunc(3*time.Second, func() { r.cmd.Process.Kill() })
	defer stop.Stop()
	r.cmd.Wait()
}

// exchange returns nil after accept has approved the result. A wrong answer ends
// the connection, because nothing after it can be trusted to be in order.
func (r *Remote) exchange(q request, accept func(json.RawMessage) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fault != nil {
		return r.fault
	}
	data, err := json.Marshal(q)
	if err != nil {
		return err
	}
	if len(data) >= maxRequest {
		return errors.New("заявката към регистъра е твърде голяма")
	}
	type outcome struct {
		answer answer
		err    error
	}
	finished := make(chan outcome, 1)
	go func() {
		var o outcome
		var line []byte
		if _, o.err = r.in.Write(append(data, '\n')); o.err == nil {
			line, o.err = stream.Line(r.lines, maxAnswer)
		}
		if o.err == nil && (decodeLine(line, &o.answer) != nil || (o.answer.Error == nil) == (o.answer.Result == nil)) {
			o.err = errors.New("отсреща не отговаря nixagentctl registry")
		}
		finished <- o
	}()
	var o outcome
	silent := time.NewTimer(r.limit)
	defer silent.Stop()
	select {
	case o = <-finished:
	case <-silent.C:
		o.err = errors.New("регистърът не отговори навреме")
		r.cmd.Process.Kill()
	case <-r.ctx.Done():
		select {
		case o = <-finished:
		case <-time.After(r.grace):
			o.err = errors.New("прекъснато")
			r.cmd.Process.Kill()
		}
	}
	if e := o.answer.Error; o.err == nil && e != nil {
		e.Message = oneLine(e.Message)
		return e
	}
	if o.err == nil && !largeAnswers[q.Action] && len(o.answer.Result) > maxOrdinary {
		o.err = errors.New("отговорът е твърде дълъг")
	}
	if o.err == nil {
		o.err = accept(o.answer.Result)
	}
	if o.err == nil {
		return nil
	}
	r.fault = fmt.Errorf("връзката с регистъра е прекратена: %w", o.err)
	if actions[q.Action].change {
		return fmt.Errorf("%w. Последната промяна може да е записана, проверете преди да я повторите", r.fault)
	}
	return r.fault
}

func ask[T any](r *Remote, q request, checks ...func(T) error) (T, error) {
	var out, none T
	err := r.exchange(q, func(data json.RawMessage) error {
		// Only a pointer may be missing.
		if string(data) == "null" && reflect.TypeOf(&out).Elem().Kind() != reflect.Pointer && reflect.TypeOf(&out).Elem().Kind() != reflect.Slice {
			return errors.New("празен отговор")
		}
		if reflect.TypeOf(&out).Elem().Kind() == reflect.Slice && reflect.TypeOf(&out).Elem().Elem().Kind() != reflect.Uint8 {
			var parts []json.RawMessage
			if err := json.Unmarshal(data, &parts); err != nil {
				return fmt.Errorf("неразбираем отговор: %w", err)
			}
			if len(parts) > maxList {
				return errors.New("отговорът е твърде дълъг")
			}
		}
		if err := json.Unmarshal(data, &out); err != nil {
			return fmt.Errorf("неразбираем отговор: %w", err)
		}
		if err := inspect(reflect.ValueOf(&out).Elem()); err != nil {
			return err
		}
		for _, check := range checks {
			if err := check(out); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	return out, nil
}

// tell expects the empty answer of an action that only succeeds or fails.
func (r *Remote) tell(q request) error {
	return r.exchange(q, func(data json.RawMessage) error {
		if string(data) != "null" {
			return errors.New("неочакван отговор")
		}
		return nil
	})
}

// asked refuses another machine than the one that was named. Otherwise the
// registry could move a signature to a machine of its choice.
func asked(ref string) func(Machine) error {
	return func(m Machine) error {
		tenant, name, exact := strings.Cut(ref, "/")
		switch {
		case machineID.MatchString(ref) && m.ID == ref,
			!machineID.MatchString(ref) && (exact && m.Tenant == tenant && m.Name == name ||
				!exact && (m.Name == ref || len(ref) >= 8 && strings.HasPrefix(m.ID, ref))):
			return nil
		}
		return errors.New("регистърът върна друга машина")
	}
}

// named is stricter: a short name is a machine without a client.
func named(ref string) func(Machine) error {
	return func(m Machine) error {
		if tenant, name, err := ParseRef(ref); err != nil || m.Tenant != tenant || m.Name != name {
			return errors.New("регистърът върна друга машина")
		}
		return nil
	}
}

var (
	checkCode   = regexp.MustCompile("^[0-9a-f]{4}(?:-[0-9a-f]{4}){2}$")
	machineID   = regexp.MustCompile("^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	networkName = regexp.MustCompile("^[a-z0-9-]{1,40}$")
)

// oneLine keeps a text from adding lines of its own to a table or a message.
func oneLine(s string) string { return monitor.Printable(strings.ReplaceAll(s, "\n", " ")) }

// inspect cleans every text and refuses machines, requests, networks and relays
// with impossible names. Bytes are left alone.
func inspect(v reflect.Value) error {
	if r, ok := v.Interface().(proto.Result); ok {
		// Only the answer of a machine may have more lines.
		r.Action, r.Status, r.Message = oneLine(r.Action), oneLine(r.Status), printable(r.Message)
		v.Set(reflect.ValueOf(r))
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(oneLine(v.String()))
	case reflect.Pointer:
		if !v.IsNil() {
			return inspect(v.Elem())
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := range v.Len() {
			if err := inspect(v.Index(i)); err != nil {
				return err
			}
		}
	case reflect.Map:
		clean := reflect.MakeMap(v.Type())
		for _, k := range v.MapKeys() {
			key, value := reflect.New(k.Type()).Elem(), reflect.New(v.Type().Elem()).Elem()
			key.Set(k)
			value.Set(v.MapIndex(k))
			if err := errors.Join(inspect(key), inspect(value)); err != nil {
				return err
			}
			clean.SetMapIndex(key, value)
		}
		if !v.IsNil() {
			v.Set(clean)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				if err := inspect(f); err != nil {
					return err
				}
			}
		}
		switch x := v.Interface().(type) {
		case Machine:
			if !machineID.MatchString(x.ID) || !nameRe.MatchString(x.Name) || x.Tenant != "" && !nameRe.MatchString(x.Tenant) {
				return errors.New("регистърът върна машина с невалидно име или ID")
			}
		case Joining:
			if !checkCode.MatchString(x.Check) || x.Tenant != "" && !nameRe.MatchString(x.Tenant) {
				return errors.New("регистърът върна невалидна чакаща машина")
			}
		case Relay:
			if x.Name != "" && !nameRe.MatchString(x.Name) || x.MachineID != "" && !machineID.MatchString(x.MachineID) {
				return errors.New("регистърът върна сървър за среща с невалидно име")
			}
			for _, a := range x.Addresses {
				if !proto.ValidPeer(a) {
					return errors.New("регистърът върна невалиден адрес за среща")
				}
			}
		case Meeting:
			if !networkName.MatchString(x.Name) {
				return errors.New("регистърът върна служебна мрежа с невалидно име")
			}
			for _, p := range x.Peers {
				if !proto.ValidPeer(p) {
					return errors.New("регистърът върна невалиден адрес за среща")
				}
			}
		}
	}
	return nil
}

// cleanLines passes the messages of the process on without control characters.
type cleanLines struct {
	to   io.Writer
	rest []byte
}

func (c *cleanLines) Write(p []byte) (int, error) {
	c.rest = append(c.rest, p...)
	for {
		i := bytes.IndexByte(c.rest, '\n')
		if i < 0 && len(c.rest) < 4096 {
			return len(p), nil
		}
		if i < 0 {
			i = len(c.rest) - 1
		}
		line := bytes.TrimRight(c.rest[:i+1], "\r\n")
		if _, err := fmt.Fprintln(c.to, monitor.Printable(string(line))); err != nil {
			return 0, err
		}
		c.rest = c.rest[i+1:]
	}
}

func (r *Remote) Trust() (StoredTrust, error)  { return ask[StoredTrust](r, request{Action: "trust"}) }
func (r *Remote) HubKey() ([]byte, error)      { return ask[[]byte](r, request{Action: "hub-key"}) }
func (r *Remote) Machines() ([]Machine, error) { return ask[[]Machine](r, request{Action: "machines"}) }
func (r *Remote) Find(ref string) (Machine, error) {
	return ask[Machine](r, request{Action: "find", Ref: ref}, asked(ref))
}
func (r *Remote) Views() ([]View, error) { return ask[[]View](r, request{Action: "views"}) }
func (r *Remote) View(ref string) (View, error) {
	return ask[View](r, request{Action: "view", Ref: ref}, func(v View) error { return asked(ref)(v.Machine) })
}
func (r *Remote) Inventory(id string) (InventoryView, error) {
	return ask[InventoryView](r, request{Action: "inventory", ID: id})
}
func (r *Remote) Releases(id string) ([]proto.Release, error) {
	return ask[[]proto.Release](r, request{Action: "releases", ID: id})
}
func (r *Remote) StoredRelease(id string, seq uint64) (StoredRelease, error) {
	return ask[StoredRelease](r, request{Action: "release", ID: id, Seq: seq})
}
func (r *Remote) Result(id string, seq uint64) (proto.Result, error) {
	return ask[proto.Result](r, request{Action: "result", ID: id, Seq: seq})
}
func (r *Remote) Results(id string, limit int) ([]proto.Result, error) {
	return ask[[]proto.Result](r, request{Action: "results", ID: id, Limit: limit})
}
func (r *Remote) Relays() ([]Relay, error) { return ask[[]Relay](r, request{Action: "relays"}) }
func (r *Remote) Carrier() (*proto.Carrier, error) {
	return ask[*proto.Carrier](r, request{Action: "notice"})
}
func (r *Remote) Meeting() (*Meeting, error)  { return ask[*Meeting](r, request{Action: "meeting"}) }
func (r *Remote) Waiting() ([]Joining, error) { return ask[[]Joining](r, request{Action: "waiting"}) }
func (r *Remote) Sample(id string, seq uint64) (*ProcessView, error) {
	return ask[*ProcessView](r, request{Action: "sample", ID: id, Seq: seq})
}

func (r *Remote) PutTrust(env proto.Envelope) error {
	return r.tell(request{Action: "put-trust", Envelope: env})
}
func (r *Remote) PutRelease(env proto.Envelope) error {
	return r.tell(request{Action: "put-release", Envelope: env})
}
func (r *Remote) PutOrder(env proto.Envelope) error {
	return r.tell(request{Action: "put-order", Envelope: env})
}
func (r *Remote) PutNotice(c proto.Carrier) error {
	return r.tell(request{Action: "put-notice", Carrier: c})
}
func (r *Remote) ClaimMachine(ref, project string) (Machine, error) {
	return ask[Machine](r, request{Action: "claim", Ref: ref, Project: project}, named(ref))
}
func (r *Remote) PutInvite(m Machine, trust uint64, hash string, expires time.Time) (Machine, error) {
	return ask[Machine](r, request{Action: "put-invite", Machine: &m, Trust: trust, Hash: hash, Expires: &expires}, asked(m.ID))
}
func (r *Remote) PutNetworkKey(id, invite, pubkey string) error {
	return r.tell(request{Action: "put-network-key", ID: id, Hash: invite, Pubkey: pubkey})
}
func (r *Remote) PutJoinCode(c JoinCode, trust uint64, network, pubkey string) error {
	return r.tell(request{Action: "put-join-code", Code: &c, Trust: trust, Network: network, Pubkey: pubkey})
}
func (r *Remote) StartApproval(check, ref string, reinstall bool) (Approval, error) {
	return ask[Approval](r, request{Action: "start-approval", Check: check, Ref: ref, Force: reinstall})
}
func (r *Remote) PutApproval(check, ref string, reinstall bool, trust uint64, token string) (Machine, error) {
	return ask[Machine](r, request{Action: "put-approval", Check: check, Ref: ref, Force: reinstall, Trust: trust, Token: token})
}
func (r *Remote) Reject(check string) error { return r.tell(request{Action: "reject", Check: check}) }
func (r *Remote) Rename(id, to string) (Machine, error) {
	return ask[Machine](r, request{Action: "rename", ID: id, To: to}, asked(id), named(to))
}
func (r *Remote) Revoke(ref string) error { return r.tell(request{Action: "revoke", Ref: ref}) }
func (r *Remote) SetMeeting(peers []string) (*Meeting, error) {
	return ask[*Meeting](r, request{Action: "set-meeting", Addresses: peers}, func(m *Meeting) error {
		if m == nil || !slices.Equal(m.Peers, peers) {
			return errors.New("регистърът върна други адреси за среща")
		}
		return nil
	})
}
func (r *Remote) AddRelayForMachine(name string, addresses []string, note, ref string) error {
	return r.tell(request{Action: "add-relay", Name: name, Addresses: addresses, Note: note, Ref: ref})
}
func (r *Remote) RemoveRelay(name string, force bool) error {
	return r.tell(request{Action: "remove-relay", Name: name, Force: force})
}
func (r *Remote) StopProcesses(id string, seq uint64) error {
	return r.tell(request{Action: "stop-processes", ID: id, Seq: seq})
}

// OpenSession turns the connection into the session. The registry cannot be
// asked anything after that.
func (r *Remote) OpenSession(ctx context.Context, env proto.Envelope) (io.ReadWriteCloser, error) {
	if err := r.tell(request{Action: "open-session", Envelope: env}); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fault = errors.New("връзката с регистъра вече е за сесията")
	return remoteSession{r.lines, r.in, r.out}, nil
}

type remoteSession struct {
	io.Reader
	in  io.WriteCloser
	out io.Closer
}

func (s remoteSession) Write(p []byte) (int, error) { return s.in.Write(p) }
func (s remoteSession) CloseWrite() error           { return s.in.Close() }
func (s remoteSession) Close() error                { return errors.Join(s.in.Close(), s.out.Close()) }
