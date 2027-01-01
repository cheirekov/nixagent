package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/pin"
	"github.com/cheirekov/nixagent/internal/proto"
)

type Server struct {
	Store Store

	mu          sync.Mutex
	byKey       map[string]Machine
	loaded      time.Time
	sampled     map[string]time.Time
	inventories map[string]*inventoryState
	sessions    sessions
}

// lookup keeps the registry in memory for a few seconds, which is also the
// longest time a revoked key can still be used.
func (s *Server) lookup(key []byte) (Machine, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.byKey[string(key)]; ok && time.Since(s.loaded) < 3*time.Second {
		return m, true
	}
	if time.Since(s.loaded) >= 500*time.Millisecond {
		all, err := s.Store.Machines()
		if err != nil {
			log.Printf("регистърът не може да се прочете: %v", err)
			return Machine{}, false
		}
		s.byKey, s.loaded = map[string]Machine{}, time.Now()
		for _, m := range all {
			if len(m.Key) > 0 {
				s.byKey[string(m.Key)] = m
			}
		}
	}
	m, ok := s.byKey[string(key)]
	return m, ok
}

func (s *Server) forget() {
	s.mu.Lock()
	s.loaded = time.Time{}
	s.mu.Unlock()
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		http.Error(w, "неразбираема заявка", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/join", s.join)
	mux.HandleFunc("POST /v1/poll", s.poll)
	mux.HandleFunc("POST /v1/processes", s.processes)
	mux.HandleFunc("POST /v1/inventory", s.inventory)
	mux.HandleFunc("GET /v1/session", s.session)
	return mux
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	key, err := pin.PeerKey(r.TLS)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	var req proto.EnrollRequest
	if !decode(w, r, 16<<10, &req) {
		return
	}
	if err := s.Store.Enroll(req, key); err != nil {
		log.Printf("отказана регистрация от %s: %v", r.RemoteAddr, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	s.forget()
	log.Printf("регистрирана машина %s от %s", req.Machine, r.RemoteAddr)
	reply(w, proto.EnrollResponse{V: proto.Version, Time: time.Now().UTC()})
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) ([]byte, Machine, bool) {
	key, err := pin.PeerKey(r.TLS)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return nil, Machine{}, false
	}
	m, ok := s.lookup(key)
	if !ok {
		http.Error(w, "машината не е регистрирана или достъпът ѝ е отнет", http.StatusForbidden)
	}
	return key, m, ok
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	key, m, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var req proto.PollRequest
	if !decode(w, r, 2<<20, &req) {
		return
	}
	if req.V != proto.Version {
		http.Error(w, "неподдържана версия на агента", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	res := proto.PollResponse{V: proto.Version, Tasks: []proto.Task{}, Acked: []uint64{}}
	if req.Report.Relay != nil && !req.Report.Relay.Valid(now) {
		req.Report.Relay = nil
	}
	res.WantInventory = s.wantInventory(m.ID, req.InventoryHash)
	for _, result := range req.Results {
		if err := s.Store.AddResult(m.ID, result); err != nil {
			log.Printf("%s: резултатът не е записан: %v", m.Name, err)
			continue
		}
		res.Acked = append(res.Acked, result.Seq)
		s.sessions.fail(sessionID{m.ID, result.Seq}, printable(result.Message))
	}
	s.mu.Lock()
	if s.sampled == nil {
		s.sampled = map[string]time.Time{}
	}
	// An unavailable monitor is a heartbeat, not a sample with zero free RAM.
	sample := !req.Report.MonitorUnavailable && now.Sub(s.sampled[m.ID]) >= 5*time.Minute
	if sample {
		s.sampled[m.ID] = now
	}
	s.mu.Unlock()
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	st := Status{Seen: now, Remote: remote, ClockSkew: req.Report.Time.Sub(now).Seconds(), LastOrder: req.LastOrder, TrustSeq: req.TrustSeq, NoticeSeq: req.NoticeSeq, Report: req.Report}
	// SaveStatus stores disks verbatim. Keep the live report even if the
	// history line would exceed the reader limit.
	if sample && len(st.Report.Disks) > 0 {
		disks, err := json.Marshal(st.Report.Disks)
		if err != nil || len(disks) > historyLimit-1024 {
			sample = false
			log.Printf("%s: твърде голяма извадка за историята", m.Name)
		}
	}
	if err := s.Store.SaveStatus(m.ID, st, sample); err != nil {
		log.Printf("%s: състоянието не е записано: %v", m.Name, err)
	}

	deadline := now.Add(time.Duration(min(max(req.Wait, 0), 55)) * time.Second)
	for {
		if t, err := s.Store.Trust(); err == nil && t.Envelope != nil && t.Trust.Seq > req.TrustSeq {
			res.Trust = t.Envelope
		}
		// Only agents that sent the field know how to acknowledge a notice.
		if req.NoticeSeq != nil {
			if c, err := s.Store.Carrier(); err == nil && c != nil && c.Notice != nil {
				var n proto.Notice
				if proto.DecodeStrict(c.Notice.Payload, &n) == nil && n.Seq > *req.NoticeSeq {
					res.Carrier = c
				}
			}
		}
		tasks, err := s.Store.Pending(m.ID, req.LastOrder)
		if err != nil {
			log.Printf("%s: задачите не могат да се прочетат: %v", m.Name, err)
		}
		if tasks = s.deliverable(m.ID, req.Report.Capabilities, tasks); len(tasks) > 0 {
			res.Tasks = tasks
		}
		if res.WantInventory || len(res.Tasks) > 0 || len(res.Acked) > 0 || res.Trust != nil || res.Carrier != nil || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Second):
		}
		if cur, ok := s.lookup(key); !ok || !bytes.Equal(cur.Key, key) {
			http.Error(w, "достъпът е отнет", http.StatusForbidden)
			return
		}
	}
	res.Time = time.Now().UTC()
	reply(w, res)
}

// Serve runs the agent endpoint and the local dashboard until ctx ends.
func (s *Server) Serve(ctx context.Context, listen, web string) error {
	key, err := files.ReadKey(s.Store.path("hub.key"))
	if err != nil {
		return err
	}
	conf, err := pin.Server(key)
	if err != nil {
		return err
	}
	agents := &http.Server{
		Addr: listen, Handler: s.Handler(), TLSConfig: conf, MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(quiet{}, "", 0),
	}
	ctx, stopAll := context.WithCancel(ctx)
	defer stopAll()
	// Reports matter more than sessions.
	if local, err := s.Store.listenSessions(); err != nil {
		log.Printf("сервизните сесии няма да работят: %v", err)
	} else {
		defer local.Close()
		if err := s.Store.closeSessions(); err != nil {
			log.Printf("старите сесии не са приключени: %v", err)
		}
		go s.acceptSessions(ctx, local)
	}
	fail := make(chan error, 2)
	servers := []*http.Server{agents}
	go func() { fail <- agents.ListenAndServeTLS("", "") }()
	if web != "" {
		dash, err := s.dashboard(web)
		if err != nil {
			return err
		}
		servers = append(servers, dash)
		go func() { fail <- dash.ListenAndServe() }()
		log.Printf("таблото е на %s, адрес за вход дава nixagentctl dashboard", web)
	}
	go s.Store.probeRelays(ctx)
	go s.Store.forgetSamples(ctx)
	log.Printf("агентите се свързват на %s", listen)
	select {
	case <-ctx.Done():
		err = nil
	case err = <-fail:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range servers {
		if srv.Shutdown(stop) != nil {
			srv.Close()
		}
	}
	return err
}

// quiet drops handshake noise from port scanners.
type quiet struct{}

func (quiet) Write(p []byte) (int, error) { return len(p), nil }
