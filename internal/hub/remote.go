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
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

// Remote is a registry behind a process, usually ssh. The other side may be
// compromised, so its text is cleaned and its names are checked before use.
type Remote struct {
	ctx   context.Context
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines *bufio.Scanner

	mu    sync.Mutex
	fault error
	// grace is how long an answer may take after an interruption, so that a
	// command can still tell the machine to stop.
	grace time.Duration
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
	r := &Remote{ctx: context.Background(), cmd: cmd, in: in, lines: bufio.NewScanner(out)}
	r.lines.Buffer(nil, maxAnswer)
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
	r.Skew, r.grace = time.Until(h.Time), 5*time.Second
	return nil
}

// Close ends the process.
func (r *Remote) Close() {
	r.in.Close()
	stop := time.AfterFunc(3*time.Second, func() { r.cmd.Process.Kill() })
	defer stop.Stop()
	r.cmd.Wait()
}

func (r *Remote) exchange(q request) (json.RawMessage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fault != nil {
		return nil, r.fault
	}
	data, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	if len(data) >= maxRequest {
		return nil, errors.New("заявката към регистъра е твърде голяма")
	}
	type outcome struct {
		answer answer
		err    error
	}
	finished := make(chan outcome, 1)
	go func() {
		var o outcome
		if _, o.err = r.in.Write(append(data, '\n')); o.err == nil && !r.lines.Scan() {
			if o.err = r.lines.Err(); o.err == nil {
				o.err = io.EOF
			}
		}
		if o.err == nil && json.Unmarshal(r.lines.Bytes(), &o.answer) != nil {
			o.err = errors.New("отсреща не отговаря nixagentctl registry")
		}
		finished <- o
	}()
	var o outcome
	select {
	case o = <-finished:
	case <-r.ctx.Done():
		select {
		case o = <-finished:
		case <-time.After(r.grace):
			o.err = errors.New("прекъснато")
			r.cmd.Process.Kill()
		}
	}
	if o.err != nil {
		r.fault = fmt.Errorf("няма връзка с регистъра: %w", o.err)
		if actions[q.Action].change {
			return nil, fmt.Errorf("%w. Последната промяна може да е записана, проверете преди да я повторите", r.fault)
		}
		return nil, r.fault
	}
	if e := o.answer.Error; e != nil {
		e.Message = printable(e.Message)
		return nil, e
	}
	return o.answer.Result, nil
}

func ask[T any](r *Remote, q request) (T, error) {
	var out, none T
	data, err := r.exchange(q)
	if err != nil {
		return none, err
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return none, fmt.Errorf("неразбираем отговор от регистъра: %w", err)
	}
	if err := inspect(reflect.ValueOf(&out).Elem()); err != nil {
		return none, err
	}
	return out, nil
}

func (r *Remote) tell(q request) error {
	_, err := r.exchange(q)
	return err
}

var (
	machineID   = regexp.MustCompile("^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	networkName = regexp.MustCompile("^[a-z0-9-]{1,40}$")
)

// inspect removes control characters from every text and refuses machines and
// networks with impossible names. Bytes are left alone.
func inspect(v reflect.Value) error {
	switch v.Kind() {
	case reflect.String:
		v.SetString(printable(v.String()))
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
	return ask[Machine](r, request{Action: "find", Ref: ref})
}
func (r *Remote) Views() ([]View, error) { return ask[[]View](r, request{Action: "views"}) }
func (r *Remote) View(ref string) (View, error) {
	return ask[View](r, request{Action: "view", Ref: ref})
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
	return ask[Machine](r, request{Action: "claim", Ref: ref, Project: project})
}
func (r *Remote) PutInvite(m Machine, trust uint64, hash string, expires time.Time) (Machine, error) {
	return ask[Machine](r, request{Action: "put-invite", Machine: &m, Trust: trust, Hash: hash, Expires: &expires})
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
	return ask[Machine](r, request{Action: "rename", ID: id, To: to})
}
func (r *Remote) Revoke(ref string) error { return r.tell(request{Action: "revoke", Ref: ref}) }
func (r *Remote) SetMeeting(peers []string) (*Meeting, error) {
	return ask[*Meeting](r, request{Action: "set-meeting", Addresses: peers})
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
