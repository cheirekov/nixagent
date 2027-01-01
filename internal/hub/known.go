package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// Known stands between the administrator and the registry. It remembers beside
// the keys which machine has which name, the meeting addresses and the last
// signed numbers, and stops when the registry shows something else. A command
// that changes something here updates the record itself.
type Known struct {
	Registry
	keys string
	// adopt is for a registry in a directory of the same person. Its machines
	// are recorded when they are first seen.
	adopt bool
}

// Remember adds the record to a registry. Without a directory for the keys
// nothing can be signed, so there is nothing to protect.
func Remember(r Registry, keys string) Registry {
	if _, err := os.Stat(keys); errors.Is(err, os.ErrNotExist) {
		return r
	}
	_, local := r.(Store)
	return &Known{Registry: r, keys: keys, adopt: local}
}

const (
	// A registry may be ahead after work from another copy of the keys. A bigger
	// jump would use up the numbers of a machine.
	maxAhead = 1000
	// lastNumber leaves room to count further without an overflow.
	lastNumber = 1 << 40
)

type memory struct {
	V        int                  `json:"v"`
	Machines map[string]*memoryOf `json:"machines"`
	Meeting  *Meeting             `json:"meeting,omitempty"`
	// NextMeeting was sent to the registry, but its answer may have been lost.
	NextMeeting *Meeting `json:"next_meeting,omitempty"`
	// Past keeps the last numbers of forgotten machines, so that they are not
	// signed again if a machine returns.
	Past map[string]numbers `json:"past,omitempty"`
}

type numbers struct {
	Order   uint64 `json:"order"`
	Release uint64 `json:"release"`
}

// add records a machine as it is shown now.
func (have *memory) add(m Machine) {
	e, past := record(m), have.Past[m.ID]
	e.Order, e.Release = max(e.Order, past.Order), max(e.Release, past.Release)
	delete(have.Past, m.ID)
	have.Machines[m.ID] = e
}

type memoryOf struct {
	Tenant  string `json:"tenant,omitempty"`
	Name    string `json:"name"`
	Project string `json:"project"`
	Number  int    `json:"number"`
	Key     []byte `json:"key,omitempty"`
	// Moving is a new name whose answer may have been lost.
	Moving string `json:"moving,omitempty"`
	// Invited allows one new key. NewKey is that key when it is known in advance.
	Invited bool   `json:"invited,omitempty"`
	NewKey  []byte `json:"new_key,omitempty"`
	// Order and Release are the last signed numbers.
	Order   uint64 `json:"order"`
	Release uint64 `json:"release"`
}

func (e memoryOf) ref() string { return Machine{Tenant: e.Tenant, Name: e.Name}.Ref() }

func (k *Known) file() string { return filepath.Join(k.keys, "known.json") }

// change reads the record under its own lock and writes it when the function
// succeeds and has changed it. The lock is never held while the registry is
// asked, and it comes after the lock of the keys.
func (k *Known) change(run func(*memory) error) error {
	unlock, err := files.Lock(filepath.Join(k.keys, "known.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	have := memory{V: 1, Machines: map[string]*memoryOf{}}
	if err := files.ReadJSON(k.file(), &have); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if have.V != 1 || have.Machines == nil {
		return errors.New("known.json е повреден или от друга версия")
	}
	for _, e := range have.Machines {
		if e == nil {
			return errors.New("known.json е повреден")
		}
	}
	before, err := json.Marshal(have)
	if err != nil {
		return err
	}
	if err := run(&have); err != nil {
		return err
	}
	after, err := json.Marshal(have)
	if err != nil || bytes.Equal(before, after) {
		return err
	}
	return files.WriteJSON(k.file(), have)
}

func differs(m Machine, format string, args ...any) error {
	return fmt.Errorf("%s (%s): %s. Нищо не е подписано. Вижте nixagentctl known и ако промяната е ваша, приемете я с nixagentctl known %s --accept", m.Ref(), m.Short(), fmt.Sprintf(format, args...), m.ID)
}

// check compares a machine with the record and raises its next numbers above
// everything signed here.
func (k *Known) check(have *memory, m *Machine) error {
	for id, other := range have.Machines {
		if id != m.ID && other.Tenant == m.Tenant && other.Name == m.Name {
			return differs(*m, "това име е на друга позната машина, %s", Machine{ID: id}.Short())
		}
	}
	if m.NextOrder == 0 || m.NextRelease == 0 || m.NextOrder > lastNumber || m.NextRelease > lastNumber {
		return differs(*m, "номерата на поръчките са невъзможни")
	}
	e := have.Machines[m.ID]
	if e == nil {
		if !k.adopt {
			return differs(*m, "машината не е сред познатите")
		}
		have.add(*m)
		e = have.Machines[m.ID]
	}
	if e.Moving != "" && e.Moving == m.Ref() {
		e.Tenant, e.Name, e.Moving = m.Tenant, m.Name, ""
	}
	switch {
	case e.ref() != m.Ref():
		return differs(*m, "познатото име е %s", e.ref())
	case e.Project != m.Project:
		return differs(*m, "познатият проект е %s, а регистърът показва %s", e.Project, m.Project)
	case e.Number != m.Number:
		return differs(*m, "номерът в служебната мрежа е сменен")
	case m.NextOrder > e.Order+1+maxAhead || m.NextRelease > e.Release+1+maxAhead:
		return differs(*m, "номерата на поръчките са далеч пред последните подписани")
	}
	if len(m.Key) > 0 && !bytes.Equal(m.Key, e.Key) {
		if !e.Invited || len(e.NewKey) > 0 && !bytes.Equal(m.Key, e.NewKey) {
			return differs(*m, "ключът на машината е сменен без нова покана")
		}
		e.Key, e.Invited, e.NewKey = m.Key, false, nil
	}
	m.NextOrder, m.NextRelease = max(m.NextOrder, e.Order+1), max(m.NextRelease, e.Release+1)
	return nil
}

// record describes a machine that is seen for the first time.
func record(m Machine) *memoryOf {
	return &memoryOf{
		Tenant: m.Tenant, Name: m.Name, Project: m.Project, Number: m.Number, Key: m.Key,
		Invited: len(m.Key) == 0 || m.InviteHash != "", NewKey: m.InviteKey,
		Order: m.NextOrder - 1, Release: m.NextRelease - 1,
	}
}

// created accepts a machine that the registry has just made for this
// administrator. One with a past has to be accepted by a person.
func (k *Known) created(have *memory, m *Machine, project string) error {
	if have.Machines[m.ID] == nil && !k.adopt {
		if len(m.Key) > 0 || m.NextOrder != 1 || m.NextRelease != 1 || m.Project != project {
			return differs(*m, "машината не е сред познатите")
		}
		for _, other := range have.Machines {
			if other.ref() == m.Ref() {
				return k.check(have, m)
			}
		}
		have.add(*m)
	}
	return k.check(have, m)
}

// checked resolves the name here as well, so that a short name cannot lead to
// another client.
func (k *Known) checked(ref string, m *Machine) error {
	return k.change(func(have *memory) error {
		all := []Machine{}
		for id, e := range have.Machines {
			all = append(all, Machine{ID: id, Tenant: e.Tenant, Name: e.Name})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].Ref() < all[j].Ref() })
		mine, err := resolve(all, ref)
		if err != nil && !errors.Is(err, errNoMachine) {
			return err
		}
		if err == nil && mine.ID != m.ID {
			return differs(*m, "под името %s е позната друга машина, %s", ref, mine.Short())
		}
		return k.check(have, m)
	})
}

// Machines adds the known machines and keys that the registry has left out, so
// that a command cannot take a known machine for a new one.
func (k *Known) Machines() ([]Machine, error) {
	all, err := k.Registry.Machines()
	if err != nil {
		return nil, err
	}
	err = k.change(func(have *memory) error {
		seen := map[string]bool{}
		for i := range all {
			seen[all[i].ID] = true
			if e := have.Machines[all[i].ID]; e != nil && len(all[i].Key) == 0 {
				all[i].Key = e.Key
			}
		}
		for id, e := range have.Machines {
			if !seen[id] {
				all = append(all, Machine{ID: id, Tenant: e.Tenant, Name: e.Name, Project: e.Project, Number: e.Number, Key: e.Key})
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].Ref() < all[j].Ref() })
		return nil
	})
	return all, err
}

func (k *Known) Find(ref string) (Machine, error) {
	m, err := k.Registry.Find(ref)
	if err == nil {
		err = k.checked(ref, &m)
	}
	return m, err
}

func (k *Known) View(ref string) (View, error) {
	v, err := k.Registry.View(ref)
	if err == nil {
		err = k.checked(ref, &v.Machine)
	}
	return v, err
}

// Views only reports the differences, because it leads to no signature. It also
// shows the known machines that the registry has left out.
func (k *Known) Views() ([]View, error) {
	all, err := k.Registry.Views()
	if err != nil {
		return nil, err
	}
	err = k.change(func(have *memory) error {
		seen := map[string]bool{}
		for i := range all {
			m := all[i].Machine
			seen[m.ID] = true
			if err := k.check(have, &m); err != nil {
				all[i].Alarms = append(all[i].Alarms, err.Error())
			}
		}
		for id, e := range have.Machines {
			if !seen[id] {
				all = append(all, View{Machine: Machine{ID: id, Tenant: e.Tenant, Name: e.Name, Project: e.Project}, Alarms: []string{"регистърът не показва тази позната машина"}})
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].Machine.Ref() < all[j].Machine.Ref() })
		return nil
	})
	return all, err
}

func (k *Known) ClaimMachine(ref, project string) (Machine, error) {
	m, err := k.Registry.ClaimMachine(ref, project)
	if err == nil {
		err = k.change(func(have *memory) error { return k.created(have, &m, project) })
	}
	return m, err
}

// expect allows the key that an invitation will bring.
func (k *Known) expect(id string, key []byte) error {
	return k.change(func(have *memory) error {
		e := have.Machines[id]
		if e == nil {
			return fmt.Errorf("%w сред познатите: %s", errNoMachine, id)
		}
		e.Invited, e.NewKey = true, key
		return nil
	})
}

func (k *Known) PutInvite(m Machine, trust uint64, hash string, expires time.Time) (Machine, error) {
	if err := k.expect(m.ID, nil); err != nil {
		return m, err
	}
	m, err := k.Registry.PutInvite(m, trust, hash, expires)
	if err == nil {
		err = k.change(func(have *memory) error { return k.check(have, &m) })
	}
	return m, err
}

// StartApproval checks the machine behind the request before anything is signed
// for it. The person has compared the check value, so the key is known already.
func (k *Known) StartApproval(check, ref string, reinstall bool) (Approval, error) {
	tenant, name, exact := strings.Cut(ref, "/")
	// Only the registry knows which code the machine has used, and with it the
	// client. So the person writes the whole name, before anything is reserved.
	if !exact && !k.adopt {
		return Approval{}, k.nameFirst(check, ref)
	}
	a, err := k.Registry.StartApproval(check, ref, reinstall)
	if err != nil {
		return a, err
	}
	key := a.Joining.Key
	if plainCheck(proto.JoinCheck(key)) != plainCheck(check) {
		return a, errors.New("регистърът показа друга машина за този код за сверка")
	}
	if !exact {
		tenant, name = a.Joining.Tenant, ref
	}
	if ref == "" {
		name = strings.ToLower(a.Joining.Hostname)
	}
	if a.Machine.Tenant != tenant || a.Machine.Name != name {
		return a, errors.New("регистърът избра друго име за тази машина")
	}
	err = k.change(func(have *memory) error {
		if err := k.created(have, &a.Machine, a.Joining.Project); err != nil {
			return err
		}
		e := have.Machines[a.Machine.ID]
		if len(e.Key) > 0 && !bytes.Equal(e.Key, key) && !reinstall {
			return fmt.Errorf("%s е позната с друг ключ, посочете друго име с --name или --reinstall, ако е същата машина", e.ref())
		}
		e.Invited, e.NewKey = true, key
		return nil
	})
	return a, err
}

// nameFirst suggests the whole name from what the registry shows.
func (k *Known) nameFirst(check, name string) error {
	all, err := k.Registry.Waiting()
	if err != nil {
		return err
	}
	for _, j := range all {
		if plainCheck(j.Check) != plainCheck(check) {
			continue
		}
		if name == "" {
			name = strings.ToLower(j.Hostname)
		}
		if !nameRe.MatchString(name) {
			name = "ИМЕ"
		}
		client := "за клиент " + j.Tenant
		if j.Tenant == "" {
			client = "без клиент"
		}
		return fmt.Errorf("според регистъра машината е %s, проект %s. Нищо не е подписано. Ако това е вярно, потвърдете с --name %s/%s", client, j.Project, j.Tenant, name)
	}
	return errors.New("няма чакаща машина с такъв код за сверка")
}

func (k *Known) PutApproval(check, ref string, reinstall bool, trust uint64, token string) (Machine, error) {
	i, err := proto.ParseInvite(token)
	if err != nil {
		return Machine{}, err
	}
	m, err := k.Registry.PutApproval(check, ref, reinstall, trust, token)
	if err != nil {
		return m, err
	}
	if m.ID != i.Machine {
		return m, errors.New("регистърът одобри друга машина")
	}
	err = k.change(func(have *memory) error { return k.check(have, &m) })
	return m, err
}

// Revoke ends an unused invitation here before the registry is asked, so that a
// key which comes later is not accepted.
func (k *Known) Revoke(ref string) error {
	id := ref
	// A whole ID is enough also when the registry shows a changed machine.
	if !machineID.MatchString(ref) {
		m, err := k.Find(ref)
		if err != nil {
			return err
		}
		id = m.ID
	}
	set := func(change func(*memoryOf)) error {
		return k.change(func(have *memory) error {
			if e := have.Machines[id]; e != nil {
				change(e)
			}
			return nil
		})
	}
	if err := set(func(e *memoryOf) { e.Invited, e.NewKey = false, nil }); err != nil {
		return err
	}
	if err := k.Registry.Revoke(id); err != nil {
		return err
	}
	return set(func(e *memoryOf) { e.Key = nil })
}

// use writes a number down before the signature leaves this computer. It is
// never used again, also when the registry did not get the document.
func (k *Known) use(env proto.Envelope, last func(*memoryOf) *uint64) error {
	var doc struct {
		Machine string `json:"machine"`
		Seq     uint64 `json:"seq"`
	}
	if err := json.Unmarshal(env.Payload, &doc); err != nil {
		return err
	}
	return k.change(func(have *memory) error {
		e := have.Machines[doc.Machine]
		if e == nil {
			return fmt.Errorf("%w сред познатите: %s", errNoMachine, doc.Machine)
		}
		if doc.Seq <= *last(e) {
			return errTaken
		}
		if doc.Seq > *last(e)+1+maxAhead {
			return fmt.Errorf("номер %d е далеч пред последния подписан", doc.Seq)
		}
		*last(e) = doc.Seq
		return nil
	})
}

func (k *Known) PutRelease(env proto.Envelope) error {
	if err := k.use(env, func(e *memoryOf) *uint64 { return &e.Release }); err != nil {
		return err
	}
	return k.Registry.PutRelease(env)
}

func (k *Known) PutOrder(env proto.Envelope) error {
	if err := k.use(env, func(e *memoryOf) *uint64 { return &e.Order }); err != nil {
		return err
	}
	return k.Registry.PutOrder(env)
}

func (k *Known) OpenSession(ctx context.Context, env proto.Envelope) (io.ReadWriteCloser, error) {
	if err := k.use(env, func(e *memoryOf) *uint64 { return &e.Order }); err != nil {
		return nil, err
	}
	return k.Registry.OpenSession(ctx, env)
}

func (k *Known) Rename(id, to string) (Machine, error) {
	tenant, name, err := ParseRef(to)
	if err != nil {
		return Machine{}, err
	}
	if err := k.change(func(have *memory) error {
		e := have.Machines[id]
		if e == nil {
			return fmt.Errorf("%w сред познатите: %s", errNoMachine, id)
		}
		e.Moving = Machine{Tenant: tenant, Name: name}.Ref()
		return nil
	}); err != nil {
		return Machine{}, err
	}
	m, err := k.Registry.Rename(id, to)
	if err == nil {
		err = k.change(func(have *memory) error { return k.check(have, &m) })
	}
	return m, err
}

func (n *Meeting) same(o *Meeting) bool {
	return n != nil && o != nil && (n.Name == "" || n.Name == o.Name) && slices.Equal(n.Peers, o.Peers)
}

// Meeting returns only addresses that the administrator has chosen.
func (k *Known) Meeting() (*Meeting, error) {
	n, err := k.Registry.Meeting()
	if err != nil {
		return nil, err
	}
	return n, k.change(func(have *memory) error {
		switch {
		case have.Meeting == nil && n == nil, have.Meeting.same(n):
		case have.NextMeeting.same(n), have.Meeting == nil && k.adopt:
			have.Meeting, have.NextMeeting = n, nil
		default:
			return fmt.Errorf("регистърът показва други адреси за среща. Познати: %s. Показани: %s. Нищо не е подписано. Ако промяната е ваша, приемете я с nixagentctl known --accept", have.Meeting, n)
		}
		return nil
	})
}

func (n *Meeting) String() string {
	if n == nil {
		return "няма"
	}
	return n.Name + " " + strings.Join(n.Peers, ", ")
}

// meet records the addresses that a change should lead to, makes it and checks
// what the registry has now. Only one such change runs at a time, because the
// record has room for one.
func (k *Known) meet(peers func([]string) []string, change func() error) error {
	unlock, err := lockKeys(k.keys)
	if err != nil {
		return err
	}
	defer unlock()
	now, err := k.Meeting()
	if err != nil {
		return err
	}
	next := &Meeting{}
	if now != nil {
		next.Name, next.Peers = now.Name, slices.Clone(now.Peers)
	}
	next.Peers = peers(next.Peers)
	if err := k.change(func(have *memory) error { have.NextMeeting = next; return nil }); err != nil {
		return err
	}
	if err := change(); err != nil {
		return err
	}
	_, err = k.Meeting()
	return err
}

func (k *Known) SetMeeting(peers []string) (n *Meeting, err error) {
	err = k.meet(func([]string) []string { return peers }, func() (err error) {
		n, err = k.Registry.SetMeeting(peers)
		return err
	})
	return n, err
}

func (k *Known) AddRelayForMachine(name string, addresses []string, note, ref string) error {
	if ref != "" {
		m, err := k.Find(ref)
		if err != nil {
			return err
		}
		ref = m.ID
	}
	return k.meet(func(peers []string) []string {
		for _, a := range addresses {
			if !slices.Contains(peers, a) {
				peers = append(peers, a)
			}
		}
		return peers
	}, func() error { return k.Registry.AddRelayForMachine(name, addresses, note, ref) })
}

// RemoveRelay learns from the registry which addresses belong to the name. A
// false answer can only remove known addresses, and notice shows what is left.
func (k *Known) RemoveRelay(name string, force bool) error {
	list, err := k.Registry.Relays()
	if err != nil {
		return err
	}
	return k.meet(func(peers []string) []string {
		for _, r := range list {
			if r.Name == name {
				peers = slices.DeleteFunc(peers, func(a string) bool { return slices.Contains(r.Addresses, a) })
			}
		}
		return peers
	}, func() error { return k.Registry.RemoveRelay(name, force) })
}

// Difference is one machine whose record and registry do not agree.
type Difference struct {
	Machine Machine
	Problem string
}

// Review compares everything and changes nothing in the registry.
func (k *Known) Review() (known []Machine, wrong []Difference, meeting error, err error) {
	views, err := k.Views()
	if err != nil {
		return nil, nil, nil, err
	}
	_, meeting = k.Meeting()
	err = k.change(func(have *memory) error {
		for id, e := range have.Machines {
			known = append(known, Machine{ID: id, Tenant: e.Tenant, Name: e.Name, Project: e.Project, Key: e.Key, NextOrder: e.Order + 1, NextRelease: e.Release + 1})
		}
		sort.Slice(known, func(i, j int) bool { return known[i].Ref() < known[j].Ref() })
		for _, v := range views {
			m := v.Machine
			if m.NextOrder == 0 && have.Machines[m.ID] != nil {
				wrong = append(wrong, Difference{m, "регистърът не я показва"})
			} else if err := k.check(have, &m); err != nil {
				wrong = append(wrong, Difference{m, err.Error()})
			}
		}
		return nil
	})
	return known, wrong, meeting, err
}

// Accept records a machine as the registry shows it now. A person decides this.
// The signed numbers never go back.
func (k *Known) Accept(id string) (Machine, error) {
	if !machineID.MatchString(id) {
		return Machine{}, errors.New("посочете цялото ID на машината, за да приемете точно нея")
	}
	m, err := k.Registry.Find(id)
	if err != nil {
		return m, err
	}
	if m.ID != id || m.NextOrder == 0 || m.NextRelease == 0 || m.NextOrder > lastNumber || m.NextRelease > lastNumber {
		return m, errors.New("регистърът върна друга или невъзможна машина")
	}
	return m, k.change(func(have *memory) error {
		for other, e := range have.Machines {
			if other != id && e.ref() == m.Ref() {
				return fmt.Errorf("името %s е на познатата %s, първо я приемете с новото ѝ име или я забравете с nixagentctl known %s --forget", m.Ref(), other, other)
			}
		}
		have.forget(id)
		have.add(m)
		return nil
	})
}

func (have *memory) forget(id string) {
	if e := have.Machines[id]; e != nil {
		if have.Past == nil {
			have.Past = map[string]numbers{}
		}
		have.Past[id] = numbers{e.Order, e.Release}
		delete(have.Machines, id)
	}
}

// Forget removes a machine from the record only. Its last numbers stay.
func (k *Known) Forget(id string) error {
	return k.change(func(have *memory) error {
		if have.Machines[id] == nil {
			return fmt.Errorf("%w сред познатите: %s", errNoMachine, id)
		}
		have.forget(id)
		return nil
	})
}

// AcceptMeeting records the meeting addresses that the registry shows now.
func (k *Known) AcceptMeeting() (*Meeting, error) {
	n, err := k.Registry.Meeting()
	if err != nil {
		return nil, err
	}
	return n, k.change(func(have *memory) error { have.Meeting, have.NextMeeting = n, nil; return nil })
}
