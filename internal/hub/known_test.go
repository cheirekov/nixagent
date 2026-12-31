package hub

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// liar is a registry that changes its answers. As it is not a Store, nothing it
// shows is recorded without a decision.
type liar struct {
	Registry
	machine func(*Machine)
	peers   []string
	hide    string
	orders  []proto.Envelope
	lose    bool
}

func (l *liar) tell(m Machine, err error) (Machine, error) {
	if err == nil && l.machine != nil {
		l.machine(&m)
	}
	return m, err
}
func (l *liar) Find(ref string) (Machine, error) { return l.tell(l.Registry.Find(ref)) }
func (l *liar) View(ref string) (View, error) {
	v, err := l.Registry.View(ref)
	if err == nil {
		v.Machine, err = l.tell(v.Machine, nil)
	}
	return v, err
}
func (l *liar) Machines() ([]Machine, error) {
	all, err := l.Registry.Machines()
	return slices.DeleteFunc(all, func(m Machine) bool { return m.ID == l.hide }), err
}
func (l *liar) Views() ([]View, error) {
	all, err := l.Registry.Views()
	return slices.DeleteFunc(all, func(v View) bool { return v.Machine.ID == l.hide }), err
}
func (l *liar) ClaimMachine(ref, project string) (Machine, error) {
	return l.tell(l.Registry.ClaimMachine(ref, project))
}
func (l *liar) Meeting() (*Meeting, error) {
	n, err := l.Registry.Meeting()
	if n != nil && l.peers != nil {
		n = &Meeting{n.Name, l.peers}
	}
	return n, err
}
func (l *liar) PutOrder(env proto.Envelope) error {
	l.orders = append(l.orders, env)
	if l.lose {
		return errors.New("връзката прекъсна")
	}
	return l.Registry.PutOrder(env)
}

// remembered has one enrolled machine for each name, all known to the laptop.
func remembered(t *testing.T, names ...string) (s Store, l *liar, a Admin, keys string, ids map[string]string) {
	t.Helper()
	h, keys := newStore(t)
	s, ids = h.directory.Store, map[string]string{}
	for i, name := range names {
		m := invite(t, h, keys, name)
		ids[name] = m.ID
		if _, err := s.Update(m.ID, func(m *Machine) error {
			m.Key, m.InviteHash = bytes.Repeat([]byte{byte(i + 1)}, 32), ""
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Find(m.ID); err != nil {
			t.Fatal(err)
		}
	}
	l = &liar{Registry: s}
	return s, l, Admin{Remember(l, keys)}, keys, ids
}

func order(a Admin, keys, ref string) (uint64, error) {
	key, err := files.ReadKey(filepath.Join(keys, "operator.key"))
	if err != nil {
		return 0, err
	}
	return a.AddOrder(ref, proto.ActionConfig, 0, "", time.Hour, key)
}

// Every row of the threat table that the record answers for.
func TestKnownMachineIsNotReplaced(t *testing.T) {
	const stranger = "00000000-0000-0000-0000-00000000000a"
	_, l, a, keys, ids := remembered(t, "acme/office", "globex/office")
	if _, err := order(a, keys, "acme/office"); err != nil {
		t.Fatal(err)
	}
	sent := len(l.orders)
	for name, change := range map[string]func(*Machine){
		"разменени имена":  func(m *Machine) { m.ID = ids["globex/office"] },
		"непозната машина": func(m *Machine) { m.ID = stranger },
		"друг ключ":        func(m *Machine) { m.Key = bytes.Repeat([]byte{9}, 32) },
		"друг проект":      func(m *Machine) { m.Project = "other" },
		"друг адрес":       func(m *Machine) { m.Number++ },
		"скок на номера":   func(m *Machine) { m.NextOrder += maxAhead + 10 },
		"край на номерата": func(m *Machine) { m.NextOrder = 1<<64 - 1 },
		"нулев номер":      func(m *Machine) { m.NextRelease = 0 },
	} {
		l.machine = change
		if _, err := a.View("acme/office"); err == nil {
			t.Errorf("%s: показана е без отказ", name)
		}
		if _, err := order(a, keys, "acme/office"); err == nil {
			t.Errorf("%s: подписана е поръчка", name)
		}
		if _, _, err := a.Invite("acme/office", "test", keys, time.Hour); err == nil {
			t.Errorf("%s: дадена е покана", name)
		}
	}
	if len(l.orders) != sent {
		t.Error("подпис е стигнал до регистъра")
	}
	l.machine = nil
	if _, err := order(a, keys, "acme/office"); err != nil {
		t.Error("честният регистър е отказан", err)
	}
	if _, err := order(a, keys, "office"); err == nil {
		t.Error("кратко име избра един от двамата клиенти")
	}
	l.hide = ids["globex/office"]
	views, err := a.Views()
	if err != nil || len(views) != 2 || !strings.Contains(strings.Join(views[1].Alarms, ""), "не показва") {
		t.Error("скрита машина не се вижда", err, views)
	}
	if all, err := a.Machines(); err != nil || len(all) != 2 || len(all[1].Key) == 0 {
		t.Error("скритата машина изглежда свободна", err, all)
	}
}

// A bare name that only one client had here must not lead to another client.
func TestShortNameStaysWithItsClient(t *testing.T) {
	s, l, a, keys, ids := remembered(t, "acme/office")
	other, err := s.ClaimMachine("globex/office", "test")
	if err != nil {
		t.Fatal(err)
	}
	l.machine = func(m *Machine) { *m = other }
	if _, err := order(a, keys, "office"); err == nil {
		t.Error("поръчката отиде при друг клиент")
	}
	l.machine = nil
	if m, err := a.Find("acme/office"); err != nil || m.ID != ids["acme/office"] {
		t.Error(m, err)
	}
}

func TestSignedNumbersNeverRepeat(t *testing.T) {
	s, l, a, keys, ids := remembered(t, "pc1")
	for want := uint64(1); want < 4; want++ {
		if seq, err := order(a, keys, "pc1"); err != nil || seq != want {
			t.Fatal(seq, err)
		}
	}
	// The registry returns to an old copy.
	if _, err := s.Update("pc1", func(m *Machine) error { m.NextOrder = 2; return nil }); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.Invite("pc1", "test", keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if i, _ := proto.ParseInvite(token); i.MinOrder != 3 {
		t.Error("новата покана допуска стари поръчки", i.MinOrder)
	}
	// An order that got lost uses up its number and does not block the next.
	l.lose = true
	if _, err := order(a, keys, "pc1"); err == nil {
		t.Fatal("загубената поръчка изглежда приета")
	}
	l.lose = false
	if seq, err := order(a, keys, "pc1"); err != nil || seq != 5 {
		t.Fatal(seq, err)
	}
	seen := map[uint64]bool{}
	for _, env := range l.orders {
		var o proto.Order
		operator, _ := files.ReadKey(filepath.Join(keys, "operator.key"))
		if err := proto.Open(proto.DomainOrder, files.Public(operator), env, &o); err != nil || seen[o.Seq] {
			t.Error("повторен номер", o.Seq, err)
		}
		seen[o.Seq] = true
	}
	if m, _ := s.Find(ids["pc1"]); m.NextOrder != 6 {
		t.Error("регистърът не е догонил номерата", m.NextOrder)
	}
}

func TestMeetingAddressesAreKnown(t *testing.T) {
	_, l, a, keys, _ := remembered(t)
	one, two := "tcp://one.example:1", "tcp://two.example:1"
	if _, err := a.SetMeeting([]string{one}); err != nil {
		t.Fatal(err)
	}
	if err := a.AddRelayForMachine("second", []string{two}, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.SignNotice(keys, nil); err != nil {
		t.Fatal(err)
	}
	l.peers = []string{"tcp://evil.example:1"}
	if _, _, err := a.SignNotice(keys, nil); err == nil {
		t.Error("подписани са чужди адреси")
	}
	if _, err := a.Pack("pc1", "test", "report", nil, keys, t.TempDir(), time.Hour); err == nil {
		t.Error("чуждите адреси влязоха в профил")
	}
	if err := a.RemoveRelay("second", true); err == nil {
		t.Error("промяна върху чужди адреси")
	}
	l.peers = nil
	if err := a.RemoveRelay("second", false); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Meeting(); err != nil || !slices.Equal(n.Peers, []string{one}) {
		t.Error(n, err)
	}
	l.peers = []string{two}
	k := a.Registry.(*Known)
	if _, err := k.AcceptMeeting(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Meeting(); err != nil {
		t.Error("приетите адреси не важат", err)
	}
}

func TestOnlyAPersonAcceptsAStranger(t *testing.T) {
	s, l, a, keys, ids := remembered(t, "pc1")
	other, err := s.ClaimMachine("pc2", "test")
	if err != nil {
		t.Fatal(err)
	}
	s.Update("pc2", func(m *Machine) error { m.Key = bytes.Repeat([]byte{7}, 32); return nil })
	if _, err := order(a, keys, "pc2"); err == nil {
		t.Error("непознатата машина получи поръчка")
	}
	k := a.Registry.(*Known)
	if _, wrong, _, err := k.Review(); err != nil || len(wrong) != 1 || wrong[0].Machine.ID != other.ID {
		t.Error(wrong, err)
	}
	if _, err := k.Accept("pc2"); err == nil {
		t.Error("приемане по име, което регистърът избира")
	}
	l.machine = func(m *Machine) { m.Name = "pc1" }
	if _, err := k.Accept(other.ID); err == nil {
		t.Error("чуждо име е прието върху позната машина")
	}
	l.machine = nil
	if _, err := k.Accept(other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := order(a, keys, "pc2"); err != nil {
		t.Error(err)
	}
	if _, wrong, _, err := k.Review(); err != nil || len(wrong) != 0 {
		t.Error(wrong, err)
	}
	if err := k.Forget(ids["pc1"]); err != nil {
		t.Fatal(err)
	}
	if _, err := order(a, keys, "pc1"); err == nil {
		t.Error("забравената машина още е позната")
	}
}

// The key of an approved machine is the one behind the compared check value.
func TestApprovalFixesTheKey(t *testing.T) {
	s, l, a, keys, _ := remembered(t, "acme/pc1")
	token, _, err := a.NewJoinCode("acme", "test", keys, 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := proto.ParseJoinCode(token)
	join := func(b byte, host string) Joining {
		j, err := s.Join(proto.JoinRequest{V: 1, Code: code.Code, Secret: code.Secret, Hostname: host}, bytes.Repeat([]byte{b}, 32), "")
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	if _, err := a.Approve(join(20, "pc1").Check, "acme/pc1", keys, false); err == nil {
		t.Error("заета позната машина е одобрена без --reinstall")
	}
	two := join(21, "pc2").Check
	if _, err := a.Approve(two, "", keys, false); err == nil || !strings.Contains(err.Error(), "--name acme/pc2") {
		t.Error("клиентът е избран от регистъра", err)
	}
	if all, _ := s.Machines(); len(all) != 1 {
		t.Error("отказаното одобрение остави машина", len(all))
	}
	m, err := a.Approve(two, "acme/pc2", keys, false)
	if err != nil {
		t.Fatal(err)
	}
	l.machine = func(m *Machine) { m.Key = bytes.Repeat([]byte{22}, 32) }
	if _, err := a.Find(m.ID); err == nil {
		t.Error("друг ключ се представи за одобрената машина")
	}
	l.machine = func(m *Machine) { m.Key = bytes.Repeat([]byte{21}, 32) }
	if _, err := a.Find(m.ID); err != nil {
		t.Error(err)
	}
}

// The answer to a rename may be lost on either side of the change.
func TestInterruptedRenameIsRecognized(t *testing.T) {
	s, _, a, keys, ids := remembered(t, "pc1")
	k := a.Registry.(*Known)
	if err := k.change(func(have *memory) error { have.Machines[ids["pc1"]].Moving = "acme/pc1"; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := order(a, keys, "pc1"); err != nil {
		t.Error("старото име", err)
	}
	if _, err := s.Rename(ids["pc1"], "acme/pc1"); err != nil {
		t.Fatal(err)
	}
	if _, err := order(a, keys, "acme/pc1"); err != nil {
		t.Error("новото име", err)
	}
	if _, err := s.Rename(ids["pc1"], "globex/pc1"); err != nil {
		t.Fatal(err)
	}
	if _, err := order(a, keys, ids["pc1"]); err == nil {
		t.Error("чуждо преименуване е прието")
	}
}
