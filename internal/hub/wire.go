package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
	"github.com/cheirekov/nixagent/internal/stream"
)

// The registry speaks JSON, one request and one answer per line. SSH decides who
// may start it and protects the connection.

const (
	registryVersion = 1
	maxRequest      = 1 << 20
	// The largest answer has ten results of a mebibyte in base64.
	maxAnswer = 32 << 20
	// maxList keeps many small elements from taking far more memory than text.
	maxList = 10000
	// maxOrdinary is for the answers that do not grow with the number of
	// machines, releases and results.
	maxOrdinary = 2 << 20
)

var largeAnswers = map[string]bool{"machines": true, "views": true, "releases": true, "result": true, "results": true}

type request struct {
	Action    string         `json:"action"`
	ID        string         `json:"id,omitempty"`
	Ref       string         `json:"ref,omitempty"`
	To        string         `json:"to,omitempty"`
	Project   string         `json:"project,omitempty"`
	Check     string         `json:"check,omitempty"`
	Hash      string         `json:"hash,omitempty"`
	Token     string         `json:"token,omitempty"`
	Network   string         `json:"network,omitempty"`
	Pubkey    string         `json:"pubkey,omitempty"`
	Name      string         `json:"name,omitempty"`
	Note      string         `json:"note,omitempty"`
	Addresses []string       `json:"addresses,omitempty"`
	Seq       uint64         `json:"seq,omitempty"`
	Trust     uint64         `json:"trust,omitempty"`
	Limit     int            `json:"limit,omitempty"`
	Force     bool           `json:"force,omitempty"`
	Expires   *time.Time     `json:"expires,omitempty"`
	Envelope  proto.Envelope `json:"envelope"`
	Carrier   proto.Carrier  `json:"carrier"`
	Machine   *Machine       `json:"machine,omitempty"`
	Code      *JoinCode      `json:"code,omitempty"`

	// ctx ends when the administrator leaves while a session is being opened.
	ctx context.Context
}

type answer struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  *wireError      `json:"error,omitempty"`
}

// wireError keeps the few errors that the administrator's half acts on.
type wireError struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

var wireCodes = map[string]error{"taken": errTaken, "no-machine": errNoMachine, "not-found": os.ErrNotExist}

func (e *wireError) Error() string { return e.Message }
func (e *wireError) Unwrap() error { return wireCodes[e.Code] }

type hello struct {
	V    int       `json:"v"`
	Time time.Time `json:"time"`
}

type action struct {
	// change marks an action that may have happened although its answer was lost.
	change bool
	run    func(Store, request) (any, error)
}

func done(err error) (any, error) { return nil, err }

// about reads something of one machine. The ID becomes part of a path, so it has
// to be the whole ID of a machine in the registry.
func about(run func(Store, request) (any, error)) func(Store, request) (any, error) {
	return func(s Store, r request) (any, error) {
		if _, err := s.byID(r.ID); err != nil {
			return nil, err
		}
		return run(s, r)
	}
}

// actions is all that a remote administrator can do. There is no general way to
// write a file or to run a command.
var actions = map[string]action{
	"hello": {run: func(Store, request) (any, error) { return hello{registryVersion, time.Now().UTC()}, nil }},

	"trust":     {run: func(s Store, r request) (any, error) { return s.Trust() }},
	"hub-key":   {run: func(s Store, r request) (any, error) { return s.HubKey() }},
	"machines":  {run: func(s Store, r request) (any, error) { return s.Machines() }},
	"find":      {run: func(s Store, r request) (any, error) { return s.Find(r.Ref) }},
	"views":     {run: func(s Store, r request) (any, error) { return s.Views() }},
	"view":      {run: func(s Store, r request) (any, error) { return s.View(r.Ref) }},
	"inventory": {run: about(func(s Store, r request) (any, error) { return s.Inventory(r.ID) })},
	"releases":  {run: about(func(s Store, r request) (any, error) { return s.Releases(r.ID) })},
	"release":   {run: about(func(s Store, r request) (any, error) { return s.StoredRelease(r.ID, r.Seq) })},
	"result":    {run: about(func(s Store, r request) (any, error) { return s.Result(r.ID, r.Seq) })},
	"results":   {run: about(func(s Store, r request) (any, error) { return s.Results(r.ID, r.Limit) })},
	"relays":    {run: func(s Store, r request) (any, error) { return s.Relays() }},
	"notice":    {run: func(s Store, r request) (any, error) { return s.Carrier() }},
	"meeting":   {run: func(s Store, r request) (any, error) { return s.Meeting() }},
	"waiting":   {run: func(s Store, r request) (any, error) { return s.Waiting() }},
	"sample":    {run: about(func(s Store, r request) (any, error) { return s.Sample(r.ID, r.Seq) })},

	"put-trust":   {true, func(s Store, r request) (any, error) { return done(s.PutTrust(r.Envelope)) }},
	"put-release": {true, func(s Store, r request) (any, error) { return done(s.PutRelease(r.Envelope)) }},
	"put-order":   {true, func(s Store, r request) (any, error) { return done(s.PutOrder(r.Envelope)) }},
	"put-notice":  {true, func(s Store, r request) (any, error) { return done(s.PutNotice(r.Carrier)) }},

	"claim": {true, func(s Store, r request) (any, error) { return s.ClaimMachine(r.Ref, r.Project) }},
	"put-invite": {true, func(s Store, r request) (any, error) {
		if r.Machine == nil || r.Expires == nil {
			return nil, errIncomplete
		}
		return s.PutInvite(*r.Machine, r.Trust, r.Hash, *r.Expires)
	}},
	"put-network-key": {true, about(func(s Store, r request) (any, error) { return done(s.PutNetworkKey(r.ID, r.Hash, r.Pubkey)) })},
	"put-join-code": {true, func(s Store, r request) (any, error) {
		if r.Code == nil {
			return nil, errIncomplete
		}
		return done(s.PutJoinCode(*r.Code, r.Trust, r.Network, r.Pubkey))
	}},
	"start-approval": {true, func(s Store, r request) (any, error) { return s.StartApproval(r.Check, r.Ref, r.Force) }},
	"put-approval": {true, func(s Store, r request) (any, error) {
		return s.PutApproval(r.Check, r.Ref, r.Force, r.Trust, r.Token)
	}},
	"reject":      {true, func(s Store, r request) (any, error) { return done(s.Reject(r.Check)) }},
	"rename":      {true, about(func(s Store, r request) (any, error) { return s.Rename(r.ID, r.To) })},
	"revoke":      {true, func(s Store, r request) (any, error) { return done(s.Revoke(r.Ref)) }},
	"set-meeting": {true, func(s Store, r request) (any, error) { return s.SetMeeting(r.Addresses) }},
	"add-relay": {true, func(s Store, r request) (any, error) {
		return done(s.AddRelayForMachine(r.Name, r.Addresses, r.Note, r.Ref))
	}},
	"remove-relay":   {true, func(s Store, r request) (any, error) { return done(s.RemoveRelay(r.Name, r.Force)) }},
	"stop-processes": {true, about(func(s Store, r request) (any, error) { return done(s.StopProcesses(r.ID, r.Seq)) })},
	// After this answer the connection belongs to the session.
	"open-session": {true, func(s Store, r request) (any, error) { return s.OpenSession(r.ctx, r.Envelope) }},
}

var errIncomplete = errors.New("заявката е непълна")

// decodeLine accepts exactly one document with known fields.
func decodeLine(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("излишни данни")
	}
	return nil
}

// ServeRegistry answers one administrator until the input ends.
func ServeRegistry(s Store, in io.ReadCloser, out io.WriteCloser) error {
	lines := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := stream.Line(lines, maxRequest)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		ctx, leave := context.WithCancel(context.Background())
		free := make(chan struct{})
		var q struct{ Action string }
		if json.Unmarshal(line, &q) == nil && q.Action == "open-session" {
			// The administrator sends nothing while a session is being opened, so
			// reading ahead only shows that the connection has ended.
			go func() {
				defer close(free)
				if _, err := lines.Peek(1); err != nil {
					leave()
				}
			}()
		} else {
			close(free)
		}
		a, session := respondTo(ctx, s, line)
		data, err := json.Marshal(a)
		if err == nil {
			_, err = out.Write(append(data, '\n'))
		}
		if session != nil && err == nil {
			stream.Join(context.Background(), session, standard{after{lines, free}, out, in})
		} else if session != nil {
			session.Close()
		}
		if session != nil || err != nil {
			leave()
			return err
		}
		<-free
		leave()
	}
}

// standard is the input and the output of the registry as one connection.
type standard struct {
	io.Reader
	io.WriteCloser
	in io.Closer
}

func (s standard) CloseWrite() error { return s.WriteCloser.Close() }
func (s standard) Close() error      { return errors.Join(s.in.Close(), s.WriteCloser.Close()) }

// after is a reader that may be used only when somebody else has finished with it.
type after struct {
	io.Reader
	free <-chan struct{}
}

func (a after) Read(p []byte) (int, error) {
	<-a.free
	return a.Reader.Read(p)
}

func respond(s Store, line []byte) answer {
	a, session := respondTo(context.Background(), s, line)
	if session != nil {
		session.Close()
	}
	return a
}

func respondTo(ctx context.Context, s Store, line []byte) (answer, io.ReadWriteCloser) {
	var r request
	var result any
	err := decodeLine(line, &r)
	if err != nil {
		err = fmt.Errorf("неразбираема заявка, версиите на nixagentctl може да са различни: %w", err)
	} else if a, known := actions[r.Action]; !known {
		err = fmt.Errorf("регистърът не познава действието %q, обновете nixagentctl при него", r.Action)
	} else {
		r.ctx = ctx
		result, err = a.run(s, r)
	}
	session, _ := result.(io.ReadWriteCloser)
	if session != nil {
		result = nil
	}
	var data []byte
	if err == nil {
		data, err = json.Marshal(result)
	}
	if err != nil {
		e := &wireError{Message: err.Error()}
		for code, target := range wireCodes {
			if errors.Is(err, target) {
				e.Code = code
			}
		}
		return answer{Error: e}, nil
	}
	return answer{Result: data}, session
}
