package hub

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// This file is the registry's half of every signed change. It never reads the
// administrator's keys. It accepts only finished documents, each with the next
// free number, so it can run on another machine than the one that signs.

// errTaken means that another command was first. Everything has to be read and
// signed again, because the signature covers the number.
var errTaken = errors.New("регистърът беше променен от друга команда, повторете")

// retry repeats a read, sign and put cycle that lost to another command.
func retry(cycle func() error) error {
	err := errTaken
	for i := 0; i < 30 && errors.Is(err, errTaken); i++ {
		err = cycle()
	}
	return err
}

// HubKey is the public half of the key that agents see in the connection.
func (s Store) HubKey() ([]byte, error) {
	k, err := files.ReadKey(s.path("hub.key"))
	if err != nil {
		return nil, err
	}
	return files.Public(k), nil
}

// PutTrust accepts a newer trust document, signed with the recovery key. A
// number may be missing when its document did not arrive.
func (s Store) PutTrust(env proto.Envelope) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	current, err := s.Trust()
	if err != nil {
		return err
	}
	var t proto.Trust
	if err := proto.Open(proto.DomainTrust, current.Trust.Recovery, env, &t); err != nil {
		return err
	}
	if err := t.Validate(); err != nil {
		return err
	}
	if t.Seq <= current.Trust.Seq {
		return errTaken
	}
	if t.Seq > lastNumber {
		return fmt.Errorf("номер %d е невъзможен", t.Seq)
	}
	key, err := s.HubKey()
	if err != nil {
		return err
	}
	if !bytes.Equal(t.Hub, key) {
		return errors.New("доверието е за друг ключ на управлението")
	}
	return files.WriteJSON(s.path("trust.json"), StoredTrust{Trust: t, Envelope: &env})
}

// put stores a numbered document. The number is used up durably first, so an
// interruption leaves a gap and never two documents with one number. The
// administrator may skip numbers whose documents did not arrive.
func (s Store) put(id, kind string, seq uint64, next func(*Machine) *uint64, build func(Machine) (any, error)) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	m, err := s.byID(id)
	if err != nil {
		return err
	}
	counter := next(&m)
	if seq < *counter {
		return errTaken
	}
	if seq > lastNumber {
		return fmt.Errorf("номер %d е невъзможен", seq)
	}
	doc, err := build(m)
	if err != nil {
		return err
	}
	*counter = seq + 1
	if err := s.Save(m); err != nil {
		return err
	}
	file := s.machine(m.ID, kind, seqFile(seq))
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("номер %d вече съществува, директорията вероятно е старо копие", seq)
	}
	return files.WriteJSON(file, doc)
}

// byID accepts only a whole ID, because a signed document names the machine by it.
func (s Store) byID(id string) (Machine, error) {
	m, err := s.Find(id)
	if err == nil && m.ID != id {
		err = fmt.Errorf("%w: %s", errNoMachine, id)
	}
	return m, err
}

// PutRelease accepts a release signed with the current release key.
func (s Store) PutRelease(env proto.Envelope) error {
	t, err := s.Trust()
	if err != nil {
		return err
	}
	var r proto.Release
	if err := proto.Open(proto.DomainRelease, t.Trust.Release, env, &r); err != nil {
		return fmt.Errorf("управлението не приема подписа, при сменен ключ изпълнете trust: %w", err)
	}
	return s.put(r.Machine, "releases", r.Seq,
		func(m *Machine) *uint64 { return &m.NextRelease },
		func(m Machine) (any, error) {
			if r.V != proto.Version || r.Project != m.Project {
				return nil, errors.New("изданието е за друг проект или версия")
			}
			return StoredRelease{r, env}, nil
		})
}

// PutOrder accepts an order signed with the current operator key.
func (s Store) PutOrder(env proto.Envelope) error {
	t, err := s.Trust()
	if err != nil {
		return err
	}
	var o proto.Order
	if err := proto.Open(proto.DomainOrder, t.Trust.Operator, env, &o); err != nil {
		return fmt.Errorf("управлението не приема подписа, при сменен ключ изпълнете trust: %w", err)
	}
	return s.put(o.Machine, "orders", o.Seq,
		func(m *Machine) *uint64 { return &m.NextOrder },
		func(m Machine) (any, error) {
			if len(m.Key) == 0 {
				return nil, fmt.Errorf("%s още не е регистрирана", m.Ref())
			}
			if o.V != proto.Version || o.Project != m.Project {
				return nil, errors.New("поръчката е за друг проект или версия")
			}
			task := proto.Task{Seq: o.Seq, Order: env}
			if o.Release > 0 {
				var r StoredRelease
				if err := files.ReadJSON(s.machine(m.ID, "releases", seqFile(o.Release)), &r); err != nil {
					return nil, err
				}
				task.Release = &r.Envelope
			}
			s.prune(m.ID, o.Seq)
			return task, nil
		})
}

// lastNotice is the stored notice, when its own trust document proves it. A
// previous operator can have signed it before a rotation.
func lastNotice(old *proto.Carrier, t proto.Trust) (n proto.Notice, payload []byte) {
	if old == nil || old.Notice == nil || old.Trust == nil {
		return n, nil
	}
	var prev proto.Trust
	if proto.Open(proto.DomainTrust, t.Recovery, *old.Trust, &prev) != nil || prev.Seq > t.Seq {
		return n, nil
	}
	doc, err := proto.OpenNotice(prev.Operator, *old.Notice)
	if err != nil {
		return n, nil
	}
	return doc, old.Notice.Payload
}

// PutNotice accepts a notice for the present addresses. The same notice may come
// again with the signature of a new operator.
func (s Store) PutNotice(c proto.Carrier) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	t, err := s.Trust()
	if err != nil {
		return err
	}
	if c.Notice == nil || c.Trust == nil {
		return errors.New("известието е непълно")
	}
	if t.Envelope == nil || !bytes.Equal(c.Trust.Payload, t.Envelope.Payload) || !bytes.Equal(c.Trust.Sig, t.Envelope.Sig) {
		return errTaken
	}
	n, err := proto.OpenNotice(t.Trust.Operator, *c.Notice)
	if err != nil {
		return err
	}
	net, err := s.Network()
	if err != nil {
		return err
	}
	if net == nil || !n.For(net.Name, net.Peers) {
		return errTaken
	}
	old, err := s.Carrier()
	if err != nil {
		return err
	}
	last, payload := lastNotice(old, t.Trust)
	if n.Seq < last.Seq || n.Seq == last.Seq && !bytes.Equal(payload, c.Notice.Payload) {
		return errTaken
	}
	return files.WriteJSON(s.path("notice.json"), c)
}

// ClaimMachine finds or creates the machine that an invitation is for.
func (s Store) ClaimMachine(ref, project string) (Machine, error) {
	unlock, err := s.Lock()
	if err != nil {
		return Machine{}, err
	}
	defer unlock()
	return s.claim(ref, project)
}

// unchanged reads the machine again and refuses an invitation written for an
// earlier state. The invitation carries the counters, the name and the trust.
// The administrator's counters may be ahead, and then they count here as well.
func (s Store) unchanged(m Machine, trust uint64) (Machine, error) {
	t, err := s.Trust()
	if err != nil {
		return m, err
	}
	now, err := s.byID(m.ID)
	if err != nil {
		return m, err
	}
	if t.Trust.Seq != trust || now.Ref() != m.Ref() || now.Project != m.Project || now.NextOrder > m.NextOrder || now.NextRelease > m.NextRelease {
		return m, errTaken
	}
	if m.NextOrder > lastNumber || m.NextRelease > lastNumber {
		return m, errors.New("номерата на поканата са невъзможни")
	}
	now.NextOrder, now.NextRelease = m.NextOrder, m.NextRelease
	return now, nil
}

// PutInvite makes an invitation valid. The registry learns only its hash.
func (s Store) PutInvite(m Machine, trust uint64, hash string, expires time.Time) (Machine, error) {
	unlock, err := s.Lock()
	if err != nil {
		return m, err
	}
	defer unlock()
	if m, err = s.unchanged(m, trust); err != nil {
		return m, err
	}
	m.InviteHash, m.InviteExpires, m.InviteKey = hash, expires.UTC(), nil
	return m, s.Save(m)
}

// PutJoinCode records a code and its temporary network access.
func (s Store) PutJoinCode(c JoinCode, trust uint64, network, pubkey string) error {
	if err := c.validate(); err != nil {
		return err
	}
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	t, err := s.Trust()
	if err != nil {
		return err
	}
	n, err := s.Network()
	if err != nil {
		return err
	}
	name := ""
	if n != nil {
		name = n.Name
	}
	codes, err := s.joinCodes()
	if err != nil {
		return err
	}
	if _, used := codes[c.ID]; used || t.Trust.Seq != trust || name != network || (n != nil) != (pubkey != "") {
		return errTaken
	}
	if err := s.pruneJoins(codes, time.Now().UTC()); err != nil {
		return err
	}
	if pubkey != "" {
		creds, err := s.credentials()
		if err != nil {
			return err
		}
		access, err := newCredential(pubkey, c.Expires)
		if err != nil {
			return err
		}
		access.Reusable = true
		creds[joinCredential+c.ID] = access
		if err := files.WriteJSON(s.credentialFile(), creds); err != nil {
			return err
		}
	}
	codes[c.ID] = c
	return files.WriteJSON(s.path("join-codes.json"), codes)
}

// Approval is what the administrator needs in order to sign for a waiting machine.
type Approval struct {
	Joining Joining
	Machine Machine
	Expires time.Time
}

// StartApproval checks the request and reserves the machine. Nothing is granted yet.
func (s Store) StartApproval(check, ref string, reinstall bool) (Approval, error) {
	unlock, err := s.Lock()
	if err != nil {
		return Approval{}, err
	}
	defer unlock()
	a, err := s.approval(check, ref, reinstall)
	// An earlier approval may have left access here that this one replaces.
	a.Joining.Invite, a.Joining.InviteHash, a.Joining.Credential = "", "", ""
	return a, err
}

// PutApproval grants access with an invitation made for exactly this machine and key.
func (s Store) PutApproval(check, ref string, reinstall bool, trust uint64, token string) (Machine, error) {
	i, err := proto.ParseInvite(token)
	if err != nil {
		return Machine{}, err
	}
	unlock, err := s.Lock()
	if err != nil {
		return Machine{}, err
	}
	defer unlock()
	a, err := s.approval(check, ref, reinstall)
	if err != nil {
		return a.Machine, err
	}
	a.Machine.NextOrder, a.Machine.NextRelease = max(a.Machine.NextOrder, i.MinOrder+1), max(a.Machine.NextRelease, i.MinRelease+1)
	m, err := s.unchanged(a.Machine, trust)
	if err != nil {
		return m, err
	}
	if i.Machine != m.ID || i.Name != m.Name || i.Project != m.Project || i.Trust.Seq != trust || i.MinOrder != m.NextOrder-1 || i.MinRelease != m.NextRelease-1 {
		return m, errTaken
	}
	j := a.Joining
	m.InviteHash, m.InviteExpires, m.InviteKey = hashSecret(i.Secret), a.Expires.UTC(), j.Key
	j.Invite, j.InviteHash, j.Machine, j.State = token, m.InviteHash, m.ID, proto.JoinApproved
	n, err := s.Network()
	if err != nil {
		return m, err
	}
	creds, err := s.credentials()
	if err != nil {
		return m, err
	}
	if n != nil {
		if j.Address, err = networkAddress(m.Number); err != nil {
			return m, err
		}
		var pubkey string
		if j.Credential, pubkey, err = newNetworkKey(); err != nil {
			return m, err
		}
		if creds[m.ID], err = newCredential(pubkey, machineAccess()); err != nil {
			return m, err
		}
	}
	// The invitation counts from the last write. Before it the request is not
	// live, so after an interruption the machine waits for approval again.
	if err := s.saveJoining(j); err != nil {
		return m, err
	}
	if n != nil {
		if err := files.WriteJSON(s.credentialFile(), creds); err != nil {
			return m, err
		}
	}
	return m, s.Save(m)
}

// lockKeys serializes commands that change what is kept beside the keys. It is
// always taken before the registry's own lock.
func lockKeys(keys string) (func(), error) { return files.Lock(filepath.Join(keys, "lock")) }
