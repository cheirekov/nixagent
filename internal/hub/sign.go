package hub

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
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
// registry has prepared. The registry may be on another machine.

// UpdateTrust signs new addresses and the current public keys with the recovery key.
// A different hub key needs newHub, because that key comes from the registry.
func (s Admin) UpdateTrust(addrs []string, keys string, recovery ed25519.PrivateKey, newHub bool) (StoredTrust, error) {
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
	// A document that was sent and lost has used up its number too. trust.seq
	// holds only what the registry has confirmed.
	signed := filepath.Join(keys, "trust.signed")
	var last uint64
	if err := files.ReadJSON(signed, &last); err != nil && !errors.Is(err, os.ErrNotExist) {
		return StoredTrust{}, err
	}
	t.Seq = max(t.Seq, last) + 1
	env, err := proto.Sign(proto.DomainTrust, recovery, t)
	if err != nil {
		return StoredTrust{}, err
	}
	if err := files.WriteJSON(signed, t.Seq); err != nil {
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
func (s Admin) AddRelease(name string, r proto.Release, key ed25519.PrivateKey) (proto.Release, error) {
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
func (s Admin) AddOrder(name, action string, release uint64, base string, valid time.Duration, key ed25519.PrivateKey) (uint64, error) {
	return s.order(name, action, release, base, valid, key, s.PutOrder)
}

func (s Admin) order(name, action string, release uint64, base string, valid time.Duration, key ed25519.PrivateKey, put func(proto.Envelope) error) (uint64, error) {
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
		return put(env)
	})
	return seq, err
}

// SignNotice signs the present meeting addresses. A nil list keeps the last
// signed sources. An explicit empty list removes them.
func (s Admin) SignNotice(keys string, sources []string) (c proto.Carrier, n proto.Notice, err error) {
	unlock, err := lockKeys(keys)
	if err != nil {
		return c, n, err
	}
	defer unlock()
	err = retry(func() error {
		c, n, err = s.signNotice(keys, &sources)
		return err
	})
	return c, n, err
}

// errOldNotice protects the independent channels. Without the last notice they
// would be lost in silence.
var errOldNotice = errors.New("регистърът не показва последното подписано известие, затова източниците му са неизвестни. Изпълнете notice и ги посочете с --sources, а ако няма такива, с --sources \"\"")

func (s Admin) signNotice(keys string, chosen *[]string) (proto.Carrier, proto.Notice, error) {
	var c proto.Carrier
	var n proto.Notice
	net, err := s.Meeting()
	if err != nil {
		return c, n, err
	}
	if net == nil {
		return c, n, errors.New("първо създайте служебната мрежа с nixagentctl network")
	}
	t, signed, err := s.trustDocument(keys)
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
	c.Trust = signed
	counter := filepath.Join(keys, "notice.seq")
	var seq uint64
	if err := files.ReadJSON(counter, &seq); err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, n, err
	}
	old, err := s.Carrier()
	if err != nil {
		return c, n, err
	}
	n, _ = lastNotice(old, t)
	if *chosen == nil {
		if n.Seq < seq {
			return c, n, errOldNotice
		}
		// A repeated attempt keeps them.
		*chosen = append([]string{}, n.Sources...)
	}
	sources := *chosen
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
func (s Admin) checkedTrust(keys string) (proto.Trust, error) {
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
func (s Admin) Invite(ref, project, keys string, valid time.Duration) (token string, m Machine, err error) {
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
func (s Admin) NewJoinCode(tenant, project, keys string, max int, valid time.Duration) (token string, c JoinCode, err error) {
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
		n, err := s.Meeting()
		if err != nil {
			return err
		}
		doc := proto.JoinCode{V: proto.Version, Code: c.ID, Secret: proto.NewSecret(), Trust: t}
		c.Hash = hashSecret(doc.Secret)
		network, pubkey := "", ""
		if n != nil {
			doc.Network = &proto.JoinNetwork{Name: n.Name}
			if doc.Network.Credential, pubkey, err = newNetworkKey(); err != nil {
				return err
			}
			network = n.Name
		}
		if token, err = doc.Encode(); err != nil {
			return err
		}
		return s.PutJoinCode(c, t.Seq, network, pubkey)
	})
	if err != nil {
		token = ""
	}
	return token, c, err
}

// Approve gives a waiting machine an ordinary invitation that only its key can
// use. An empty ref means the name it reported, within the client of the code.
func (s Admin) Approve(check, ref, keys string, reinstall bool) (m Machine, err error) {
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

// SignedTrust returns only what the recovery key has signed. The registry may
// have been changed or restored from an old copy, so its readable part is ignored.
func (s Admin) SignedTrust(keys string) (proto.Trust, error) {
	t, _, err := s.trustDocument(keys)
	return t, err
}

// trustDocument also returns the signed form that was checked, for passing it on.
func (s Admin) trustDocument(keys string) (proto.Trust, *proto.Envelope, error) {
	var t proto.Trust
	stored, err := s.Trust()
	if err != nil {
		return t, nil, err
	}
	var recovery []byte
	if err := files.ReadJSON(filepath.Join(keys, "recovery.pub"), &recovery); err != nil {
		return t, nil, err
	}
	if stored.Envelope == nil {
		return t, nil, errors.New("доверието в управлението не е подписано")
	}
	if err := proto.Open(proto.DomainTrust, recovery, *stored.Envelope, &t); err != nil {
		return t, nil, fmt.Errorf("доверието в управлението е подменено: %w", err)
	}
	var seq uint64
	if err := files.ReadJSON(filepath.Join(keys, "trust.seq"), &seq); err != nil {
		return t, nil, err
	}
	if t.Seq < seq {
		return t, nil, errors.New("доверието в управлението е по-старо от последното подписано")
	}
	return t, stored.Envelope, t.Validate()
}

// checkKeys finds keys that were replaced without signing a new trust document.
func checkKeys(t proto.Trust, keys string) error {
	for n, pub := range map[string][]byte{"release": t.Release, "operator": t.Operator} {
		k, err := files.ReadKey(filepath.Join(keys, n+".key"))
		if err != nil {
			return err
		}
		if !bytes.Equal(files.Public(k), pub) {
			return fmt.Errorf("ключът %s в управлението се различава от вашия, ако сте го сменили нарочно, изпълнете trust", n)
		}
	}
	return nil
}

func linksFile(keys string) string { return filepath.Join(keys, "links.json") }

// SaveLink remembers how the administrator builds a machine.
func (s Admin) SaveLink(keys, name string, l Link) error {
	unlock, err := lockKeys(keys)
	if err != nil {
		return err
	}
	defer unlock()
	m, err := s.Find(name)
	if err != nil {
		return err
	}
	links := map[string]Link{}
	if err := files.ReadJSON(linksFile(keys), &links); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l.Machine = m.ID
	links[m.Ref()] = l
	return files.WriteJSON(linksFile(keys), links)
}

// LoadLink returns an empty link for a machine that has none.
func (s Admin) LoadLink(keys string, m Machine) (Link, error) {
	links := map[string]Link{}
	if err := files.ReadJSON(linksFile(keys), &links); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Link{}, err
	}
	l, ok := links[m.Ref()]
	if ok && l.Machine != m.ID {
		return Link{}, fmt.Errorf("%s в управлението е друга машина, при умишлена смяна изпълнете link отново", m.Ref())
	}
	return l, nil
}

// SignedRelease reads a release from its signed form and ignores the readable copy.
func (s Admin) SignedRelease(id string, seq uint64, pub []byte) (proto.Release, error) {
	var r proto.Release
	stored, err := s.StoredRelease(id, seq)
	if err != nil {
		return r, err
	}
	if err := proto.Open(proto.DomainRelease, pub, stored.Envelope, &r); err != nil {
		return r, err
	}
	if r.Machine != id || r.Seq != seq {
		return r, errors.New("записът на изданието е подменен")
	}
	return r, nil
}

// Move renames a machine together with its link. Both names keep the link until
// the registry has answered, so an interruption cannot lose it.
func (s Admin) Move(keys, from, to string) (Machine, error) {
	tenant, name, err := ParseRef(to)
	if err != nil {
		return Machine{}, err
	}
	unlock, err := lockKeys(keys)
	if err != nil {
		return Machine{}, err
	}
	defer unlock()
	links := map[string]Link{}
	if err := files.ReadJSON(linksFile(keys), &links); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Machine{}, err
	}
	old, err := s.Find(from)
	if err != nil {
		return old, err
	}
	all, err := s.Machines()
	if err != nil {
		return old, err
	}
	if err := freeRef(all, old.ID, tenant, name); err != nil {
		return old, err
	}
	next := old
	next.Tenant, next.Name = tenant, name
	l, linked := links[old.Ref()]
	linked = linked && l.Machine == old.ID && old.Ref() != next.Ref()
	if linked {
		links[next.Ref()] = l
		if err := files.WriteJSON(linksFile(keys), links); err != nil {
			return old, err
		}
	}
	m, err := s.Rename(old.ID, to)
	if err != nil || !linked {
		return m, err
	}
	delete(links, old.Ref())
	return m, files.WriteJSON(linksFile(keys), links)
}

// noticeSources are the independent channels from the last signed notice.
func (s Admin) noticeSources(keys string) ([]string, error) {
	var seq uint64
	if err := files.ReadJSON(filepath.Join(keys, "notice.seq"), &seq); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	c, err := s.Carrier()
	if err != nil {
		return nil, err
	}
	if c == nil || c.Notice == nil {
		if seq > 0 {
			return nil, errOldNotice
		}
		return nil, nil
	}
	t, err := s.SignedTrust(keys)
	if err != nil {
		return nil, err
	}
	n, err := proto.OpenNotice(t.Operator, *c.Notice)
	if err == nil && n.Seq < seq {
		err = errOldNotice
	}
	return n.Sources, err
}

// JoinProfile is the public half for machines that have no name yet. Their
// addresses come after approval.
func (s Admin) JoinProfile(mode, keys string) (Profile, error) {
	p := Profile{V: 1, Mode: mode}
	var err error
	if p.Notices, err = s.noticeSources(keys); err != nil {
		return p, err
	}
	n, err := s.Meeting()
	if err == nil && n != nil {
		p.Network = &ProfileNetwork{Name: n.Name, Hub: NetworkHub + ":7443", Local: NetworkLocal, Peers: n.Peers}
	}
	return p, err
}

// Pack writes everything one machine needs to find this hub.
func (s Admin) Pack(name, project, mode string, cache *ProfileCache, keys, dir string, valid time.Duration) (Machine, error) {
	if cache != nil {
		if err := CheckCache(*cache); err != nil {
			return Machine{}, err
		}
	}
	n, err := s.Meeting()
	if err != nil {
		return Machine{}, err
	}
	sources, err := s.noticeSources(keys)
	if err != nil {
		return Machine{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Machine{}, err
	}
	token, m, err := s.Invite(name, project, keys, valid)
	if err != nil {
		return m, err
	}
	p, sec := Profile{V: 1, Name: m.Name, Mode: mode, Cache: cache, Notices: sources}, Secrets{Invite: token}
	if n != nil {
		addr, err := networkAddress(m.Number)
		if err != nil {
			return m, err
		}
		p.Network = &ProfileNetwork{Name: n.Name, Address: addr, Hub: NetworkHub + ":7443", Local: NetworkLocal, Peers: n.Peers}
		var pubkey string
		if sec.NetworkSecret, pubkey, err = newNetworkKey(); err != nil {
			return m, err
		}
		if err := s.PutNetworkKey(m.ID, m.InviteHash, pubkey); err != nil {
			return m, err
		}
	}
	if err := files.WriteJSON(filepath.Join(dir, SecretsFile), sec); err != nil {
		return m, err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return m, err
	}
	if err := files.Write(filepath.Join(dir, ProfileFile), append(data, '\n')); err != nil {
		return m, err
	}
	return m, os.Chmod(filepath.Join(dir, ProfileFile), 0o644)
}
