// Package hub is the administrator's side: a directory with the registry, keys
// and signed documents, and a server that agents dial. The command line and the
// server share the directory, so moving the hub means moving the directory.
package hub

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

// Store is the hub directory. It holds only the hub's own TLS key. The keys that
// authorize releases, orders and trust stay with the administrator.
type Store struct{ Dir string }

var errNoMachine = errors.New("няма такава машина")

type Machine struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Tenant   string    `json:"tenant,omitempty"`
	Project  string    `json:"project"`
	Created  time.Time `json:"created"`
	Enrolled time.Time `json:"enrolled"`
	Epoch    int       `json:"epoch"`
	// Number gives the machine its address in the service network.
	Number     int    `json:"number"`
	Key        []byte `json:"key"`
	Hardware   string `json:"hardware"`
	Notice     string `json:"notice"`
	InviteHash string `json:"invite_hash"`
	// InviteKey is the only key that may use the invitation, when a person has approved it.
	InviteKey     []byte    `json:"invite_key,omitempty"`
	UsedInvite    string    `json:"used_invite"`
	InviteExpires time.Time `json:"invite_expires"`
	NextOrder     uint64    `json:"next_order"`
	NextRelease   uint64    `json:"next_release"`
}

// Link connects a machine to the place where its configuration is built. It
// decides what the administrator runs and signs, so it lives with the keys.
type Link struct {
	Machine string   `json:"machine"`
	Kind    string   `json:"kind"`
	Flake   string   `json:"flake"`
	Result  string   `json:"result"`
	Publish []string `json:"publish"`
}

type Status struct {
	Seen      time.Time `json:"seen"`
	Remote    string    `json:"remote"`
	ClockSkew float64   `json:"clock_skew"`
	LastOrder uint64    `json:"last_order"`
	TrustSeq  uint64    `json:"trust_seq"`
	// NoticeSeq is the last accepted notice, missing for agents that do not know notices.
	NoticeSeq *uint64      `json:"notice_seq,omitempty"`
	Report    proto.Report `json:"report"`
}

type StoredRelease struct {
	Release  proto.Release  `json:"release"`
	Envelope proto.Envelope `json:"envelope"`
}

type StoredTrust struct {
	Trust    proto.Trust     `json:"trust"`
	Envelope *proto.Envelope `json:"envelope,omitempty"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (s Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.Dir}, parts...)...)
}
func (s Store) machine(id string, parts ...string) string {
	return s.path(append([]string{"machines", id}, parts...)...)
}
func (s Store) Lock() (func(), error) { return files.Lock(s.path("lock")) }

// Init creates keys and the first trust document. It never overwrites.
func (s Store) Init(addrs []string, keys string) error {
	if _, err := os.Stat(s.path("trust.json")); err == nil {
		return errors.New("управлението вече е създадено, за други адреси ползвайте trust")
	}
	if err := os.MkdirAll(s.path("machines"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return err
	}
	pub := map[string][]byte{}
	if err := os.MkdirAll(keys, 0o700); err != nil {
		return err
	}
	for _, n := range []string{"hub", "release", "operator", "recovery"} {
		dir := keys
		if n == "hub" {
			dir = s.Dir
		}
		k, err := files.EnsureKey(filepath.Join(dir, n+".key"))
		if err != nil {
			return err
		}
		pub[n] = files.Public(k)
	}
	// The administrator's own record of the recovery key, for when the private half is on a flash drive.
	if err := files.WriteJSON(filepath.Join(keys, "recovery.pub"), pub["recovery"]); err != nil {
		return err
	}
	t := proto.Trust{V: proto.Version, Seq: 1, Addrs: addrs, Hub: pub["hub"], Release: pub["release"], Operator: pub["operator"], Recovery: pub["recovery"]}
	if err := t.Validate(); err != nil {
		return err
	}
	recovery, err := files.ReadKey(filepath.Join(keys, "recovery.key"))
	if err != nil {
		return err
	}
	return s.saveTrust(t, keys, recovery)
}

// saveTrust signs the document. The number kept with the keys comes last, so an
// interruption leaves a registry that is newer than the record, which is valid.
func (s Store) saveTrust(t proto.Trust, keys string, recovery ed25519.PrivateKey) error {
	env, err := proto.Sign(proto.DomainTrust, recovery, t)
	if err != nil {
		return err
	}
	if err := files.WriteJSON(s.path("trust.json"), StoredTrust{Trust: t, Envelope: &env}); err != nil {
		return err
	}
	return files.WriteJSON(filepath.Join(keys, "trust.seq"), t.Seq)
}

// SignedTrust returns only what the recovery key has signed. The registry may
// have been changed or restored from an old copy, so its readable part is ignored.
func (s Store) SignedTrust(keys string) (proto.Trust, error) {
	var t proto.Trust
	stored, err := s.Trust()
	if err != nil {
		return t, err
	}
	var recovery []byte
	if err := files.ReadJSON(filepath.Join(keys, "recovery.pub"), &recovery); err != nil {
		return t, err
	}
	if stored.Envelope == nil {
		return t, errors.New("доверието в управлението не е подписано")
	}
	if err := proto.Open(proto.DomainTrust, recovery, *stored.Envelope, &t); err != nil {
		return t, fmt.Errorf("доверието в управлението е подменено: %w", err)
	}
	var seq uint64
	if err := files.ReadJSON(filepath.Join(keys, "trust.seq"), &seq); err != nil {
		return t, err
	}
	if t.Seq < seq {
		return t, errors.New("доверието в управлението е по-старо от последното подписано")
	}
	return t, t.Validate()
}

func (s Store) Trust() (StoredTrust, error) {
	var t StoredTrust
	err := files.ReadJSON(s.path("trust.json"), &t)
	if errors.Is(err, os.ErrNotExist) {
		return t, errors.New("няма управление в тази директория, започнете с nixagentctl init")
	}
	return t, err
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

// UpdateTrust signs new addresses and the current public keys with the recovery key.
// A different hub key needs newHub, because that key comes from the registry.
func (s Store) UpdateTrust(addrs []string, keys string, recovery ed25519.PrivateKey, newHub bool) (StoredTrust, error) {
	unlock, err := s.Lock()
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
	for n, dst := range map[string]*[]byte{"hub": &t.Hub, "release": &t.Release, "operator": &t.Operator} {
		dir := keys
		if n == "hub" {
			dir = s.Dir
		}
		k, err := files.ReadKey(filepath.Join(dir, n+".key"))
		if err != nil {
			return StoredTrust{}, err
		}
		if n == "hub" && !newHub && !bytes.Equal(files.Public(k), *dst) {
			return StoredTrust{}, errors.New("ключът на управлението е различен, при умишлена смяна добавете --new-hub-key")
		}
		*dst = files.Public(k)
	}
	if len(addrs) > 0 {
		t.Addrs = addrs
	}
	t.Seq++
	if err := s.saveTrust(t, keys, recovery); err != nil {
		return StoredTrust{}, err
	}
	return s.Trust()
}

func linksFile(keys string) string { return filepath.Join(keys, "links.json") }

// SaveLink remembers how the administrator builds a machine.
func (s Store) SaveLink(keys, name string, l Link) error {
	unlock, err := files.Lock(filepath.Join(keys, "lock"))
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
func (s Store) LoadLink(keys string, m Machine) (Link, error) {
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

func (s Store) Machines() ([]Machine, error) {
	dirs, err := os.ReadDir(s.path("machines"))
	if err != nil {
		return nil, err
	}
	out := []Machine{}
	for _, d := range dirs {
		var m Machine
		if err := files.ReadJSON(s.machine(d.Name(), "machine.json"), &m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref() < out[j].Ref() })
	return out, nil
}

func (s Store) Save(m Machine) error { return files.WriteJSON(s.machine(m.ID, "machine.json"), m) }

// Update changes one machine under the lock shared by all processes.
func (s Store) Update(name string, change func(*Machine) error) (Machine, error) {
	unlock, err := s.Lock()
	if err != nil {
		return Machine{}, err
	}
	defer unlock()
	m, err := s.Find(name)
	if err != nil {
		return m, err
	}
	if err := change(&m); err != nil {
		return m, err
	}
	return m, s.Save(m)
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// Invite creates the machine on first use. For a known name it keeps the ID, so
// a reinstalled machine returns to its own history.
func (s Store) Invite(ref, project, keys string, valid time.Duration) (string, Machine, error) {
	unlock, err := s.Lock()
	if err != nil {
		return "", Machine{}, err
	}
	defer unlock()
	token, m, err := s.prepareInvite(ref, project, keys, time.Now().Add(valid), nil)
	if err != nil {
		return "", m, err
	}
	return token, m, s.Save(m)
}

// prepareInvite works under the lock. The invitation counts only after the
// caller has saved the machine. With a key, only that key can use it.
func (s Store) prepareInvite(ref, project, keys string, expires time.Time, key []byte) (string, Machine, error) {
	t, err := s.SignedTrust(keys)
	if err != nil {
		return "", Machine{}, err
	}
	if err := checkKeys(t, keys); err != nil {
		return "", Machine{}, err
	}
	m, err := s.claim(ref, project)
	if err != nil {
		return "", m, err
	}
	secret := proto.NewSecret()
	m.InviteHash, m.InviteExpires, m.InviteKey = hashSecret(secret), expires.UTC(), key
	token, err := proto.Invite{
		V: proto.Version, Machine: m.ID, Name: m.Name, Project: m.Project, Secret: secret, Trust: t,
		MinOrder: m.NextOrder - 1, MinRelease: m.NextRelease - 1,
	}.Encode()
	return token, m, err
}

// create prepares the whole record aside, so the registry never holds half a machine.
func (s Store) create(tenant, name, project string) (Machine, error) {
	m := Machine{ID: proto.NewID(), Name: name, Tenant: tenant, Project: project, Created: time.Now().UTC(), NextOrder: 1, NextRelease: 1, Number: 2}
	all, err := s.Machines()
	if err != nil {
		return m, err
	}
	for _, other := range all {
		m.Number = max(m.Number, other.Number+1)
	}
	tmp, err := os.MkdirTemp(s.Dir, ".new-*")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(tmp)
	for _, d := range []string{"orders", "results", "releases"} {
		if err := os.Mkdir(filepath.Join(tmp, d), 0o700); err != nil {
			return m, err
		}
	}
	if err := files.WriteJSON(filepath.Join(tmp, "machine.json"), m); err != nil {
		return m, err
	}
	return m, os.Rename(tmp, s.machine(m.ID))
}

// Enroll accepts a one-time secret together with the key proven in the handshake.
func (s Store) Enroll(req proto.EnrollRequest, key []byte) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	all, err := s.Machines()
	if err != nil {
		return err
	}
	var m *Machine
	twin := ""
	for i := range all {
		switch {
		case all[i].ID == req.Machine:
			m = &all[i]
		case bytes.Equal(all[i].Key, key):
			return errors.New("този ключ принадлежи на друга машина")
		case req.Hardware != "" && all[i].Hardware == req.Hardware:
			twin = all[i].Ref()
		}
	}
	// The answer to a successful enrolment may have been lost. The same key with
	// the same secret may finish it, also after the deadline if the hub slept.
	if m != nil && m.UsedInvite != "" && bytes.Equal(m.Key, key) &&
		subtle.ConstantTimeCompare([]byte(hashSecret(req.Secret)), []byte(m.UsedInvite)) == 1 {
		return nil
	}
	denied := errors.New("поканата е невалидна, използвана или изтекла")
	if m == nil || m.InviteHash == "" || time.Now().After(m.InviteExpires) {
		return denied
	}
	if len(m.InviteKey) > 0 && !bytes.Equal(m.InviteKey, key) {
		return denied
	}
	if subtle.ConstantTimeCompare([]byte(hashSecret(req.Secret)), []byte(m.InviteHash)) != 1 {
		return denied
	}
	m.Notice = ""
	if twin != "" {
		m.Notice = "същият хардуер вече е регистриран като " + twin
	} else if m.Hardware != "" && req.Hardware != m.Hardware {
		m.Notice = "хардуерът е различен от предишната регистрация"
	}
	m.UsedInvite, m.InviteHash = m.InviteHash, ""
	m.Key, m.Hardware, m.Enrolled = key, req.Hardware, time.Now().UTC()
	m.Epoch++
	return s.Save(*m)
}

func seqFile(seq uint64) string { return fmt.Sprintf("%012d.json", seq) }

// publish writes a numbered document. The number is used up durably first, so
// an interruption leaves a gap and never two documents with one number.
func (s Store) publish(name, kind string, next func(*Machine) (uint64, error), build func(Machine, uint64) (any, error)) (uint64, error) {
	unlock, err := s.Lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	m, err := s.Find(name)
	if err != nil {
		return 0, err
	}
	seq, err := next(&m)
	if err != nil {
		return 0, err
	}
	doc, err := build(m, seq)
	if err != nil {
		return 0, err
	}
	if err := s.Save(m); err != nil {
		return 0, err
	}
	file := s.machine(m.ID, kind, seqFile(seq))
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("номер %d вече съществува, директорията вероятно е старо копие", seq)
	}
	return seq, files.WriteJSON(file, doc)
}

// AddRelease authorizes a path for a machine with the release key.
func (s Store) AddRelease(name string, r proto.Release, key ed25519.PrivateKey) (proto.Release, error) {
	_, err := s.publish(name, "releases",
		func(m *Machine) (uint64, error) { m.NextRelease++; return m.NextRelease - 1, nil },
		func(m Machine, seq uint64) (any, error) {
			r.V, r.Machine, r.Project, r.Seq, r.Created = proto.Version, m.ID, m.Project, seq, time.Now().UTC()
			env, err := proto.Sign(proto.DomainRelease, key, r)
			return StoredRelease{r, env}, err
		})
	return r, err
}

// SignedRelease reads a release from its signed form and ignores the readable copy.
func (s Store) SignedRelease(id string, seq uint64, pub []byte) (proto.Release, error) {
	var stored StoredRelease
	var r proto.Release
	if err := files.ReadJSON(s.machine(id, "releases", seqFile(seq)), &stored); err != nil {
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

func (s Store) Releases(id string) ([]proto.Release, error) {
	names, err := filepath.Glob(s.machine(id, "releases", "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := []proto.Release{}
	for _, n := range names {
		var r StoredRelease
		if err := files.ReadJSON(n, &r); err != nil {
			return nil, err
		}
		out = append(out, r.Release)
	}
	return out, nil
}

// AddOrder queues an action. Release 0 means that the action needs none.
func (s Store) AddOrder(name, action string, release uint64, base string, valid time.Duration, key ed25519.PrivateKey) (uint64, error) {
	return s.publish(name, "orders",
		func(m *Machine) (uint64, error) {
			if len(m.Key) == 0 {
				return 0, fmt.Errorf("%s още не е регистрирана", m.Ref())
			}
			m.NextOrder++
			return m.NextOrder - 1, nil
		},
		func(m Machine, seq uint64) (any, error) {
			now := time.Now().UTC()
			o := proto.Order{V: proto.Version, Machine: m.ID, Project: m.Project, Seq: seq, Created: now, Expires: now.Add(valid), Action: action, Release: release, Base: base}
			env, err := proto.Sign(proto.DomainOrder, key, o)
			t := proto.Task{Seq: seq, Order: env}
			if err == nil && release > 0 {
				var r StoredRelease
				err = files.ReadJSON(s.machine(m.ID, "releases", seqFile(release)), &r)
				t.Release = &r.Envelope
			}
			s.prune(m.ID, seq)
			return t, err
		})
}

const keepOrders = 100

// prune forgets old answered orders. The order goes first, so that it cannot
// look unanswered.
func (s Store) prune(id string, newest uint64) {
	names, _ := os.ReadDir(s.machine(id, "results"))
	for _, n := range names {
		seq, err := strconv.ParseUint(strings.TrimSuffix(n.Name(), ".json"), 10, 64)
		if err != nil || seq+keepOrders > newest {
			continue
		}
		if err := os.Remove(s.machine(id, "orders", n.Name())); err == nil || errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(s.machine(id, "results", n.Name()))
		}
	}
}

// Pending lists orders the agent has neither accepted nor answered.
func (s Store) Pending(id string, after uint64) ([]proto.Task, error) {
	names, err := os.ReadDir(s.machine(id, "orders"))
	if err != nil {
		return nil, err
	}
	out := []proto.Task{}
	for _, n := range names {
		seq, err := strconv.ParseUint(strings.TrimSuffix(n.Name(), ".json"), 10, 64)
		if err != nil || seq <= after {
			continue
		}
		if _, err := os.Stat(s.machine(id, "results", n.Name())); err == nil {
			continue
		}
		var t proto.Task
		if err := files.ReadJSON(s.machine(id, "orders", n.Name()), &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// Applied lists the releases a machine has confirmed, oldest first.
func (s Store) Applied(id string) []uint64 {
	var out []uint64
	_ = files.ReadJSON(s.machine(id, "applied.json"), &out)
	return out
}

// Expected is the path of the newest confirmed release.
func (s Store) Expected(id string) (string, error) {
	applied := s.Applied(id)
	if len(applied) == 0 {
		return "", nil
	}
	var r StoredRelease
	err := files.ReadJSON(s.machine(id, "releases", seqFile(applied[len(applied)-1])), &r)
	return r.Release.Path, err
}

func (s Store) AddResult(id string, r proto.Result) error {
	var t proto.Task
	if err := files.ReadJSON(s.machine(id, "orders", seqFile(r.Seq)), &t); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // Unknown to this copy of the hub. Acknowledge so that it is not repeated.
		}
		return err
	}
	var o proto.Order
	if err := proto.DecodeStrict(t.Order.Payload, &o); err != nil {
		return err
	}
	if applied := s.Applied(id); o.Action == proto.ActionApply && r.Status == proto.StatusOK &&
		(len(applied) == 0 || applied[len(applied)-1] != o.Release) {
		applied = append(applied, o.Release)
		if err := files.WriteJSON(s.machine(id, "applied.json"), applied[max(0, len(applied)-20):]); err != nil {
			return err
		}
	}
	// The machine may be compromised. The order says what was asked, and the
	// text can reach the administrator's terminal.
	r.Action, r.Message = o.Action, printable(r.Message)
	if r.Status != proto.StatusOK && r.Status != proto.StatusRejected {
		r.Status = proto.StatusFailed
	}
	// Looking at processes changes nothing and must not hide a failed update,
	// also after old results are pruned.
	if last := s.Last(id); !watched(o.Action) && (last == nil || last.Seq <= r.Seq) {
		short := r
		short.Data = nil
		if err := files.WriteJSON(s.machine(id, "last.json"), short); err != nil {
			return err
		}
	}
	return files.WriteJSON(s.machine(id, "results", seqFile(r.Seq)), r)
}

// Last is the newest answer to an order other than looking at processes.
func (s Store) Last(id string) *proto.Result {
	var r proto.Result
	if files.ReadJSON(s.machine(id, "last.json"), &r) == nil {
		return &r
	}
	// Registries from before that file have no process orders either.
	if rs := s.Results(id, 1); len(rs) > 0 && !watched(rs[0].Action) {
		return &rs[0]
	}
	return nil
}

func printable(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = monitor.Printable(lines[i])
	}
	return strings.Join(lines, "\n")
}

func (s Store) Result(id string, seq uint64) (proto.Result, error) {
	var r proto.Result
	return r, files.ReadJSON(s.machine(id, "results", seqFile(seq)), &r)
}

// Results returns the newest answers, oldest first.
func (s Store) Results(id string, limit int) []proto.Result {
	names, _ := filepath.Glob(s.machine(id, "results", "*.json"))
	sort.Strings(names)
	out := []proto.Result{}
	for _, n := range names[max(0, len(names)-limit):] {
		var r proto.Result
		if files.ReadJSON(n, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func (s Store) Status(id string) (Status, error) {
	var st Status
	err := files.ReadJSON(s.machine(id, "status.json"), &st)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	return st, err
}

const historyLimit = 2 << 20

// SaveStatus keeps the newest report and a bounded history for later charts.
func (s Store) SaveStatus(id string, st Status, sample bool) error {
	if err := files.WriteJSON(s.machine(id, "status.json"), st); err != nil || !sample {
		return err
	}
	name := s.machine(id, "history.jsonl")
	if fi, err := os.Stat(name); err == nil && fi.Size() > historyLimit {
		if err := os.Rename(name, name+".1"); err != nil {
			return err
		}
	}
	line, err := json.Marshal(map[string]any{
		"time": st.Seen, "load1": st.Report.Load1, "mem_available": st.Report.MemAvailable,
		"temp_c": st.Report.TempC, "disks": st.Report.Disks, "traffic": st.Report.Traffic, "uptime": st.Report.Uptime,
	})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

func (s Store) Revoke(name string) error {
	m, err := s.Update(name, func(m *Machine) error {
		m.Key, m.InviteHash, m.UsedInvite = nil, "", ""
		return nil
	})
	if err != nil {
		return err
	}
	_, err = s.setCredential(m.ID, "")
	return err
}

type login struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// NewLogin returns a short-lived secret that opens the dashboard once.
func (s Store) NewLogin() (string, error) {
	if _, err := s.Trust(); err != nil {
		return "", err
	}
	unlock, err := s.Lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	secret := proto.NewSecret()
	return secret, files.WriteJSON(s.path("login.json"), login{hashSecret(secret), time.Now().Add(2 * time.Minute)})
}

func (s Store) useLogin(secret string) bool {
	unlock, err := s.Lock()
	if err != nil {
		return false
	}
	defer unlock()
	var l login
	if files.ReadJSON(s.path("login.json"), &l) != nil || time.Now().After(l.Expires) ||
		subtle.ConstantTimeCompare([]byte(hashSecret(secret)), []byte(l.Hash)) != 1 {
		return false
	}
	return os.Remove(s.path("login.json")) == nil
}
