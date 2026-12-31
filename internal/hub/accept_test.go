package hub

import (
	"bytes"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// The registry has to protect itself, because later the documents come from
// another machine.
func TestRegistryAcceptsOnlyTheNextSignedDocument(t *testing.T) {
	s, keys := newStore(t)
	_, m, err := s.Invite("pc1", "test", keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	release, _ := files.ReadKey(filepath.Join(keys, "release.key"))
	operator, _ := files.ReadKey(filepath.Join(keys, "operator.key"))
	// The record of the administrator would refuse some of these by itself.
	raw := s.Registry.(*Known).Registry
	order := func() proto.Order {
		now, _ := raw.Find("pc1")
		return proto.Order{V: proto.Version, Machine: m.ID, Project: "test", Seq: now.NextOrder, Created: time.Now().UTC(), Expires: time.Now().Add(time.Hour).UTC(), Action: proto.ActionConfig}
	}
	good, _ := proto.Sign(proto.DomainOrder, operator, order())
	if err := raw.PutOrder(good); err == nil || !strings.Contains(err.Error(), "не е регистрирана") {
		t.Fatal("поръчка за нерегистрирана машина", err)
	}
	if _, err := s.Update("pc1", func(m *Machine) error { m.Key = bytes.Repeat([]byte{1}, 32); return nil }); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*proto.Order){
		"край на номерата": func(o *proto.Order) { o.Seq = lastNumber + 1 },
		"друг проект":      func(o *proto.Order) { o.Project = "other" },
		"кратко ID":        func(o *proto.Order) { o.Machine = m.Short() },
		"по име":           func(o *proto.Order) { o.Machine = "pc1" },
		"без издание":      func(o *proto.Order) { o.Action, o.Release = proto.ActionApply, 7 },
	} {
		o := order()
		change(&o)
		env, _ := proto.Sign(proto.DomainOrder, operator, o)
		if err := raw.PutOrder(env); err == nil {
			t.Errorf("%s: прието", name)
		}
	}
	foreign, _ := proto.Sign(proto.DomainOrder, release, order())
	if err := raw.PutOrder(foreign); err == nil {
		t.Error("прие поръчка с ключа за издания")
	}
	if now, _ := raw.Find("pc1"); now.NextOrder != 1 {
		t.Error("отказан документ изразходва номер", now.NextOrder)
	}
	if err := raw.PutOrder(good); err != nil {
		t.Fatal(err)
	}
	if err := raw.PutOrder(good); err == nil {
		t.Error("една поръчка беше приета два пъти")
	}
}

func TestSimultaneousOrdersGetDifferentNumbers(t *testing.T) {
	s, keys := newStore(t)
	_, m, err := s.Invite("pc1", "test", keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.Update("pc1", func(m *Machine) error { m.Key = bytes.Repeat([]byte{1}, 32); return nil })
	operator, _ := files.ReadKey(filepath.Join(keys, "operator.key"))
	var wg sync.WaitGroup
	seqs := make(chan uint64, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seq, err := s.AddOrder("pc1", proto.ActionConfig, 0, "", time.Hour, operator)
			if err != nil {
				t.Error(err)
				return
			}
			seqs <- seq
		}()
	}
	wg.Wait()
	close(seqs)
	seen := map[uint64]bool{}
	for seq := range seqs {
		seen[seq] = true
	}
	if waiting, err := s.Pending(m.ID, 0); err != nil || len(seen) != 4 || len(waiting) != 4 {
		t.Fatal(err, seen, len(waiting))
	}
}

func TestRegistryRefusesOldTrustAndNotice(t *testing.T) {
	s, keys := newStore(t)
	recovery, _ := files.ReadKey(filepath.Join(keys, "recovery.key"))
	first, _ := s.Trust()
	if _, err := s.UpdateTrust([]string{"localhost:2"}, keys, recovery, false); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTrust(*first.Envelope); err == nil {
		t.Error("прие старо доверие")
	}
	if _, err := s.SetMeeting([]string{"tcp://one.example:1"}); err != nil {
		t.Fatal(err)
	}
	old, _, err := s.SignNotice(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutNotice(old); err != nil {
		t.Error("отказа същото известие", err)
	}
	s.SetMeeting([]string{"tcp://two.example:1"})
	if err := s.PutNotice(old); err == nil {
		t.Error("прие известие за стари адреси")
	}
	if _, _, err := s.SignNotice(keys, nil); err != nil {
		t.Fatal(err)
	}
	s.SetMeeting([]string{"tcp://one.example:1"})
	if err := s.PutNotice(old); err == nil {
		t.Error("прие известие със стар номер")
	}
}

// Between the two halves another command may change what the invitation says.
func TestInvitationForChangedMachineIsRefused(t *testing.T) {
	s, keys := newStore(t)
	m, err := s.ClaimMachine("pc1", "test")
	if err != nil {
		t.Fatal(err)
	}
	trust, _ := s.Trust()
	s.Update("pc1", func(m *Machine) error { m.NextOrder++; return nil })
	if _, err := s.PutInvite(m, trust.Trust.Seq, hashSecret("x"), time.Now().Add(time.Hour)); err == nil {
		t.Error("прие покана със стар номер на поръчка")
	}
	m, _ = s.Find("pc1")
	if _, err := s.PutInvite(m, trust.Trust.Seq+1, hashSecret("x"), time.Now().Add(time.Hour)); err == nil {
		t.Error("прие покана с друго доверие")
	}
	if _, _, err := s.Invite("pc1", "test", keys, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryChecksJoinCode(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now().UTC()
	good := JoinCode{ID: "0123abcd", Hash: hashSecret("x"), Max: 1, Created: now, Expires: now.Add(time.Hour)}
	for name, change := range map[string]func(*JoinCode){
		"път в номера":    func(c *JoinCode) { c.ID = "../../x" },
		"далечно начало":  func(c *JoinCode) { c.Created, c.Expires = now.AddDate(1, 0, 0), now.AddDate(1, 0, 1) },
		"твърде много":    func(c *JoinCode) { c.Max = 201 },
		"клиент като път": func(c *JoinCode) { c.Tenant = "../a" },
	} {
		c := good
		change(&c)
		if err := s.PutJoinCode(c, 1, "", ""); err == nil {
			t.Errorf("%s: прието", name)
		}
	}
	if err := s.PutJoinCode(good, 1, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJoinCode(good, 1, "", ""); err == nil {
		t.Error("същият номер беше записан два пъти")
	}
}
