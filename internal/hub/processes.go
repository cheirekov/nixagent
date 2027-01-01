package hub

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/pin"
	"github.com/cheirekov/nixagent/internal/proto"
)

// ProcessView is the newest sample of one order. Only one is kept per machine.
type ProcessView struct {
	Seq    uint64              `json:"seq"`
	Seen   time.Time           `json:"seen"`
	Sample proto.ProcessSample `json:"sample"`
}

func (s *Server) processes(w http.ResponseWriter, r *http.Request) {
	key, err := pin.PeerKey(r.TLS)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	m, ok := s.lookup(key)
	if !ok {
		http.Error(w, "машината не е регистрирана или достъпът ѝ е отнет", http.StatusForbidden)
		return
	}
	var req proto.ProcessRequest
	if !decode(w, r, 64<<10, &req) {
		return
	}
	if req.V != proto.Version || len(req.Sample.Processes) > 64 || len(req.Sample.Connections) > 64 || len(req.Sample.Interfaces) > 64 || !s.Store.asked(m.ID, req.Seq) {
		http.Error(w, "няма такава заявка за процеси", http.StatusBadRequest)
		return
	}
	stop, err := s.Store.saveProcesses(m.ID, ProcessView{Seq: req.Seq, Seen: time.Now().UTC(), Sample: req.Sample})
	if err != nil {
		http.Error(w, "пробата не е записана", http.StatusInternalServerError)
		return
	}
	reply(w, proto.ProcessResponse{V: proto.Version, Stop: stop})
}

// watched actions only show something for a minute and change nothing.
func watched(action string) bool {
	return action == proto.ActionProcesses || action == proto.ActionConnections
}

// passing actions say nothing about the state in which the machine was left.
func passing(action string) bool { return watched(action) || action == proto.ActionSession }

// asked reports whether the administrator ordered this sample recently.
func (s Store) asked(id string, seq uint64) bool {
	var t proto.Task
	var o proto.Order
	return files.ReadJSON(s.machine(id, "orders", seqFile(seq)), &t) == nil &&
		proto.DecodeStrict(t.Order.Payload, &o) == nil &&
		watched(o.Action) && time.Since(o.Expires) < 2*time.Minute
}

// saveProcesses keeps the sample unless the administrator has closed the view.
func (s Store) saveProcesses(id string, v ProcessView) (stop bool, err error) {
	unlock, err := s.Lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	if slices.Contains(s.closedViews(id), v.Seq) {
		return true, nil
	}
	return false, files.WriteJSON(s.machine(id, "processes.json"), v)
}

func (s Store) closedViews(id string) []uint64 {
	var out []uint64
	_ = files.ReadJSON(s.machine(id, "processes.closed"), &out)
	return out
}

// forgetSamples removes what a command left behind when it was killed. Who a
// machine talks to must not stay in the registry.
func (s Store) forgetSamples(ctx context.Context) {
	for {
		found, _ := filepath.Glob(s.path("machines", "*", "processes.json"))
		for _, name := range found {
			if unlock, err := s.Lock(); err == nil {
				if fi, err := os.Stat(name); err == nil && time.Since(fi.ModTime()) > sampleLife {
					if err := os.Remove(name); err != nil {
						log.Printf("старата проба не може да се изтрие: %v", err)
					}
				}
				unlock()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

const sampleLife = 2 * time.Minute

// StopProcesses ends the samples of this order and removes the last one.
func (s Store) StopProcesses(id string, seq uint64) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	closed := append(s.closedViews(id), seq)
	err = files.WriteJSON(s.machine(id, "processes.closed"), closed[max(0, len(closed)-20):])
	if _, ok := s.Processes(id, seq); ok {
		err = errors.Join(err, os.Remove(s.machine(id, "processes.json")))
	}
	return err
}

// Processes returns the newest sample of this order, if one has arrived.
func (s Store) Processes(id string, seq uint64) (ProcessView, bool) {
	var v ProcessView
	err := files.ReadJSON(s.machine(id, "processes.json"), &v)
	return v, err == nil && v.Seq == seq
}
