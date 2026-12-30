package agent

import (
	"bytes"
	"context"
	"errors"
	"log"
	"math/rand"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/cheirekov/nixagent/internal/channel"
	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// The state directory is private. Keep the public key used at acceptance so
// that a later rotation cannot erase the sequence or the last working peers.
type savedNotice struct {
	proto.Carrier
	Operator []byte   `json:"operator"`
	Recovery []byte   `json:"recovery"`
	Previous []string `json:"previous,omitempty"`
}

func (a *Agent) loadNotice() error {
	a.notice, a.previous = proto.Notice{}, nil
	var saved savedNotice
	err := files.ReadJSON(a.path("notice.json"), &saved)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(saved.Recovery, a.state.Trust.Recovery) || saved.Notice == nil {
		return nil
	}
	n, err := proto.OpenNotice(saved.Operator, *saved.Notice)
	if err != nil {
		return err
	}
	// Changing the configured network must not allow replay under the same authority.
	a.notice.Seq = n.Seq
	if a.Network == "" || n.Network == a.Network {
		a.notice = n
		a.previous = saved.Previous
	}
	return nil
}

func (a *Agent) writePeers() {
	if a.PeersFile == "" {
		return
	}
	var data []byte
	for _, p := range union(a.notice.Peers, a.previous) {
		data = append(append(data, p...), '\n')
	}
	// A rename wakes the path unit, even if the addresses have not changed.
	old, err := os.ReadFile(a.PeersFile)
	if err == nil && bytes.Equal(data, old) || a.notice.Network == "" && errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := files.WriteMode(a.PeersFile, data, 0644); err != nil {
		log.Printf("адресите за среща не са записани: %v", err)
	}
}

// The caller holds mu. Recovery can change the operator, so check the newest
// valid trust from all sources before opening any operator document.
func (a *Agent) acceptCarriers(all []proto.Carrier) bool {
	var next *proto.Envelope
	var seq uint64
	for _, c := range all {
		if c.Trust == nil {
			continue
		}
		if t, err := a.openTrust(*c.Trust); err == nil && t.Seq > seq {
			seq, next = t.Seq, c.Trust
		}
	}
	if next != nil {
		if err := a.adoptTrust(*next); err != nil {
			log.Printf("новото доверие не е записано: %v", err)
			return false
		}
	}
	best := a.notice
	var saved savedNotice
	for _, c := range all {
		if c.Notice == nil {
			continue
		}
		n, err := proto.OpenNotice(a.state.Trust.Operator, *c.Notice)
		if err == nil && n.Seq > best.Seq && (a.Network == "" || a.Network == n.Network) {
			best = n
			saved = savedNotice{
				Carrier: c, Operator: a.state.Trust.Operator, Recovery: a.state.Trust.Recovery,
				Previous: a.fallback(n.Peers),
			}
		}
	}
	if best.Seq <= a.notice.Seq {
		return false
	}
	if err := files.WriteJSON(a.path("notice.json"), saved); err != nil {
		log.Printf("известието не е записано: %v", err)
		return false
	}
	a.notice, a.previous = best, saved.Previous
	a.writePeers()
	return true
}

// fallback is what stays beside the peers of the next notice. A notice that
// changes only the sources must not push out the last node that worked.
func (a *Agent) fallback(next []string) []string {
	if len(union(next, a.notice.Peers)) == len(union(next, nil)) {
		return a.previous
	}
	return a.notice.Peers
}

func (a *Agent) sources() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return union(a.Notices, a.notice.Sources)
}

func union(first, second []string) []string {
	var out []string
	for _, s := range slices.Concat(first, second) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func (a *Agent) fetch(ctx context.Context, c *http.Client) {
	sources := a.sources()
	replies := make(chan []proto.Carrier, len(sources))
	for _, s := range sources {
		go func() { replies <- channel.Fetch(ctx, c, s) }()
	}
	var all []proto.Carrier
	for range sources {
		select {
		case r := <-replies:
			all = append(all, r...)
		case <-ctx.Done():
			return
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	seq := a.state.Trust.Seq
	if a.acceptCarriers(all) || a.state.Trust.Seq != seq {
		signal(a.wake)
	}
}

func (a *Agent) watchNotices(ctx context.Context) {
	const offline = 5 * time.Minute
	delay, backoff := offline, 15*time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.contacted:
			delay, backoff = offline, 15*time.Minute
		case <-time.After(delay):
			a.fetch(ctx, http.DefaultClient)
			delay = min(time.Hour, backoff*9/10+time.Duration(rand.Int63n(int64(backoff/5))))
			backoff = min(2*backoff, time.Hour)
		}
	}
}
