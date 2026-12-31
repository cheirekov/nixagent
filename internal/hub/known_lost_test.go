package hub

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestForgottenMachineKeepsItsNumbers(t *testing.T) {
	s, _, a, keys, ids := remembered(t, "pc1")
	for range 3 {
		if _, err := order(a, keys, "pc1"); err != nil {
			t.Fatal(err)
		}
	}
	k := a.Registry.(*Known)
	if err := k.Forget(ids["pc1"]); err != nil {
		t.Fatal(err)
	}
	s.Update("pc1", func(m *Machine) error { m.NextOrder = 1; return nil })
	if _, err := k.Accept(ids["pc1"]); err != nil {
		t.Fatal(err)
	}
	if seq, err := order(a, keys, "pc1"); err != nil || seq != 4 {
		t.Error(seq, err)
	}
}

func TestRevokeClosesTheInvitation(t *testing.T) {
	s, l, a, keys, _ := remembered(t, "pc1")
	if _, _, err := a.Invite("pc1", "test", keys, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke("pc1"); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.Find("pc1"); len(m.Key) != 0 {
		t.Fatal("достъпът не е отнет")
	}
	l.machine = func(m *Machine) { m.Key = bytes.Repeat([]byte{9}, 32) }
	if _, err := a.Find("pc1"); err == nil {
		t.Error("ключ след отнемане е приет")
	}
	// An honest reinstallation needs nothing special.
	l.machine = nil
	if _, _, err := a.Invite("pc1", "test", keys, time.Hour); err != nil {
		t.Fatal(err)
	}
	s.Update("pc1", func(m *Machine) error { m.Key = bytes.Repeat([]byte{8}, 32); return nil })
	if _, err := order(a, keys, "pc1"); err != nil {
		t.Error(err)
	}
}

// losing drops a trust document on the way or hides the last notice.
type losing struct {
	Registry
	trust  []proto.Envelope
	lose   bool
	silent bool
}

func (l *losing) PutTrust(env proto.Envelope) error {
	l.trust = append(l.trust, env)
	if l.lose {
		return errors.New("връзката прекъсна")
	}
	return l.Registry.PutTrust(env)
}

func (l *losing) Carrier() (*proto.Carrier, error) {
	if l.silent {
		return nil, nil
	}
	return l.Registry.Carrier()
}

func TestLostTrustUsesUpItsNumber(t *testing.T) {
	h, keys := newStore(t)
	recovery, _ := files.ReadKey(filepath.Join(keys, "recovery.key"))
	l := &losing{Registry: h.Registry, lose: true}
	a := Admin{l}
	if _, err := a.UpdateTrust([]string{"one.example:1"}, keys, recovery, false); err == nil {
		t.Fatal("загубеното доверие изглежда прието")
	}
	l.lose = false
	next, err := a.UpdateTrust([]string{"two.example:1"}, keys, recovery, false)
	if err != nil || next.Trust.Seq != 3 {
		t.Fatal(next.Trust.Seq, err)
	}
	if now, err := a.SignedTrust(keys); err != nil || now.Seq != 3 || now.Addrs[0] != "two.example:1" {
		t.Error(now, err)
	}
	if err := h.PutTrust(l.trust[0]); err == nil {
		t.Error("загубеното доверие е прието след по-новото")
	}
}

func TestHiddenNoticeDoesNotLoseSources(t *testing.T) {
	h, keys := newStore(t)
	if _, err := h.SetMeeting([]string{"tcp://one.example:1"}); err != nil {
		t.Fatal(err)
	}
	l := &losing{Registry: h.Registry}
	a := Admin{l}
	sources := []string{"https://one.example/notice.json"}
	if _, _, err := a.SignNotice(keys, sources); err != nil {
		t.Fatal(err)
	}
	if _, n, err := a.SignNotice(keys, nil); err != nil || !slices.Equal(n.Sources, sources) {
		t.Fatal(n, err)
	}
	l.silent = true
	if _, _, err := a.SignNotice(keys, nil); err == nil {
		t.Error("източниците изчезнаха без предупреждение")
	}
	if _, err := a.JoinProfile("report", keys); err == nil {
		t.Error("профилът е без източници")
	}
	if _, _, err := a.SignNotice(keys, sources); err != nil {
		t.Error("изричните източници са отказани", err)
	}
}

func TestSimultaneousRelaysAreBothKnown(t *testing.T) {
	_, _, a, _, _ := remembered(t)
	var wg sync.WaitGroup
	for _, name := range []string{"one", "two", "three"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.AddRelayForMachine(name, []string{"tcp://" + name + ".example:1"}, "", ""); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n, err := a.Meeting(); err != nil || len(n.Peers) != 3 {
		t.Error(n, err)
	}
}
