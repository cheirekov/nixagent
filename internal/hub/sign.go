package hub

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// This file is the administrator's half. It reads the registry, builds a document
// itself, signs it and hands over the result. It never signs a document that the
// registry has prepared.

// UpdateTrust signs new addresses and the current public keys with the recovery key.
// A different hub key needs newHub, because that key comes from the registry.
func (s Store) UpdateTrust(addrs []string, keys string, recovery ed25519.PrivateKey, newHub bool) (StoredTrust, error) {
	unlock, err := lockKeys(keys)
	if err != nil {
		return StoredTrust{}, err
	}
	defer unlock()
	t, err := s.SignedTrust(keys)
	if err != nil {
		return StoredTrust{}, err
	}
	if !bytes.Equal(files.Public(recovery), t.Recovery) {
		return StoredTrust{}, errors.New("това не е ключът за възстановяване на това управление")
	}
	hubKey, err := s.HubKey()
	if err != nil {
		return StoredTrust{}, err
	}
	if !newHub && !bytes.Equal(hubKey, t.Hub) {
		return StoredTrust{}, errors.New("ключът на управлението е различен, при умишлена смяна добавете --new-hub-key")
	}
	t.Hub = hubKey
	for n, dst := range map[string]*[]byte{"release": &t.Release, "operator": &t.Operator} {
		k, err := files.ReadKey(filepath.Join(keys, n+".key"))
		if err != nil {
			return StoredTrust{}, err
		}
		*dst = files.Public(k)
	}
	if len(addrs) > 0 {
		t.Addrs = addrs
	}
	t.Seq++
	env, err := proto.Sign(proto.DomainTrust, recovery, t)
	if err != nil {
		return StoredTrust{}, err
	}
	if err := s.PutTrust(env); err != nil {
		return StoredTrust{}, err
	}
	// The number kept with the keys comes last, so an interruption leaves a
	// registry that is newer than the record, which is valid.
	return StoredTrust{Trust: t, Envelope: &env}, files.WriteJSON(filepath.Join(keys, "trust.seq"), t.Seq)
}

// AddRelease authorizes a path for a machine with the release key.
func (s Store) AddRelease(name string, r proto.Release, key ed25519.PrivateKey) (proto.Release, error) {
	err := retry(func() error {
		m, err := s.Find(name)
		if err != nil {
			return err
		}
		r.V, r.Machine, r.Project, r.Seq, r.Created = proto.Version, m.ID, m.Project, m.NextRelease, time.Now().UTC()
		env, err := proto.Sign(proto.DomainRelease, key, r)
		if err != nil {
			return err
		}
		return s.PutRelease(env)
	})
	return r, err
}

// AddOrder queues an action. Release 0 means that the action needs none.
func (s Store) AddOrder(name, action string, release uint64, base string, valid time.Duration, key ed25519.PrivateKey) (uint64, error) {
	var seq uint64
	err := retry(func() error {
		m, err := s.Find(name)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		seq = m.NextOrder
		env, err := proto.Sign(proto.DomainOrder, key, proto.Order{
			V: proto.Version, Machine: m.ID, Project: m.Project, Seq: seq, Created: now, Expires: now.Add(valid),
			Action: action, Release: release, Base: base,
		})
		if err != nil {
			return err
		}
		return s.PutOrder(env)
	})
	return seq, err
}

// SignNotice signs the present meeting addresses. A nil list keeps the last
// signed sources. An explicit empty list removes them.
func (s Store) SignNotice(keys string, sources []string) (c proto.Carrier, n proto.Notice, err error) {
	unlock, err := lockKeys(keys)
	if err != nil {
		return c, n, err
	}
	defer unlock()
	err = retry(func() error {
		c, n, err = s.signNotice(keys, sources)
		return err
	})
	return c, n, err
}

func (s Store) signNotice(keys string, sources []string) (proto.Carrier, proto.Notice, error) {
	var c proto.Carrier
	var n proto.Notice
	net, err := s.Network()
	if err != nil {
		return c, n, err
	}
	if net == nil {
		return c, n, errors.New("първо създайте служебната мрежа с nixagentctl network")
	}
	t, err := s.SignedTrust(keys)
	if err != nil {
		return c, n, err
	}
	key, err := files.ReadKey(filepath.Join(keys, "operator.key"))
	if err != nil {
		return c, n, err
	}
	if !bytes.Equal(t.Operator, files.Public(key)) {
		return c, n, errors.New("ключът на оператора е сменен, изпълнете trust")
	}
	trust, err := s.Trust()
	if err != nil {
		return c, n, err
	}
	c.Trust = trust.Envelope
	counter := filepath.Join(keys, "notice.seq")
	var seq uint64
	if err := files.ReadJSON(counter, &seq); err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, n, err
	}
	if n, _, err = s.lastNotice(t); err != nil {
		return c, n, err
	}
	if n.Seq > 0 && sources == nil {
		sources = n.Sources
	}
	if n.Seq == 0 || n.Seq < seq || !n.For(net.Name, net.Peers) || !slices.Equal(n.Sources, sources) {
		n = proto.Notice{V: proto.Version, Seq: max(seq, n.Seq) + 1, Created: time.Now().UTC(), Network: net.Name, Peers: net.Peers, Sources: sources}
	}
	if err := n.Validate(); err != nil {
		return c, n, err
	}
	env, err := proto.Sign(proto.DomainNotice, key, n)
	if err != nil {
		return c, n, err
	}
	c.Notice = &env
	// Reserve the number before making a signature visible in the registry.
	if err := files.WriteJSON(counter, n.Seq); err != nil {
		return c, n, err
	}
	return c, n, s.PutNotice(c)
}

// checkedTrust is the signed trust, when it still names the keys that are here.
func (s Store) checkedTrust(keys string) (proto.Trust, error) {
	t, err := s.SignedTrust(keys)
	if err == nil {
		err = checkKeys(t, keys)
	}
	return t, err
}

func newInvite(m Machine, t proto.Trust) (token, hash string, err error) {
	secret := proto.NewSecret()
	token, err = proto.Invite{
		V: proto.Version, Machine: m.ID, Name: m.Name, Project: m.Project, Secret: secret, Trust: t,
		MinOrder: m.NextOrder - 1, MinRelease: m.NextRelease - 1,
	}.Encode()
	return token, hashSecret(secret), err
}

// Invite creates the machine on first use. For a known name it keeps the ID, so
// a reinstalled machine returns to its own history.
func (s Store) Invite(ref, project, keys string, valid time.Duration) (token string, m Machine, err error) {
	err = retry(func() error {
		t, err := s.checkedTrust(keys)
		if err != nil {
			return err
		}
		if m, err = s.ClaimMachine(ref, project); err != nil {
			return err
		}
		var hash string
		if token, hash, err = newInvite(m, t); err != nil {
			return err
		}
		m, err = s.PutInvite(m, t.Seq, hash, time.Now().Add(valid))
		return err
	})
	if err != nil {
		token = ""
	}
	return token, m, err
}

// NewJoinCode creates a code for up to max machines of one client.
func (s Store) NewJoinCode(tenant, project, keys string, max int, valid time.Duration) (token string, c JoinCode, err error) {
	err = retry(func() error {
		now := time.Now().UTC()
		c = JoinCode{ID: proto.NewID()[:8], Tenant: tenant, Project: project, Max: max, Created: now, Expires: now.Add(valid)}
		if err := c.validate(); err != nil {
			return err
		}
		t, err := s.checkedTrust(keys)
		if err != nil {
			return err
		}
		n, err := s.Network()
		if err != nil {
			return err
		}
		doc := proto.JoinCode{V: proto.Version, Code: c.ID, Secret: proto.NewSecret(), Trust: t}
		c.Hash = hashSecret(doc.Secret)
		var access *credential
		network := ""
		if n != nil {
			secret, entry, err := newCredential(c.Expires)
			if err != nil {
				return err
			}
			entry.Reusable = true
			doc.Network = &proto.JoinNetwork{Name: n.Name, Credential: secret}
			access, network = &entry, n.Name
		}
		if token, err = doc.Encode(); err != nil {
			return err
		}
		return s.PutJoinCode(c, t.Seq, network, access)
	})
	if err != nil {
		token = ""
	}
	return token, c, err
}

// Approve gives a waiting machine an ordinary invitation that only its key can
// use. An empty ref means the name it reported, within the client of the code.
func (s Store) Approve(check, ref, keys string, reinstall bool) (m Machine, err error) {
	err = retry(func() error {
		t, err := s.checkedTrust(keys)
		if err != nil {
			return err
		}
		a, err := s.StartApproval(check, ref, reinstall)
		if m = a.Machine; err != nil {
			return err
		}
		// The person compared this value with the machine's screen, so it is
		// calculated here and not taken from the registry.
		if plainCheck(proto.JoinCheck(a.Joining.Key)) != plainCheck(check) {
			return errors.New("регистърът показа друга машина за този код за сверка")
		}
		token, _, err := newInvite(m, t)
		if err != nil {
			return err
		}
		m, err = s.PutApproval(check, ref, reinstall, t.Seq, token)
		return err
	})
	return m, err
}

func plainCheck(check string) string { return strings.ReplaceAll(strings.ToLower(check), "-", "") }
