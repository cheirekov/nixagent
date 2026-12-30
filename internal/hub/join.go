package hub

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/pin"
	"github.com/cheirekov/nixagent/internal/proto"
)

// JoinCode is the hub's record of a code. Every request on file uses one place.
type JoinCode struct {
	ID      string    `json:"id"`
	Hash    string    `json:"hash"`
	Tenant  string    `json:"tenant"`
	Project string    `json:"project"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Max     int       `json:"max"`
}

// Joining is a machine that waits for the administrator. Everything except the
// key, the remote address and the times is only what the machine says.
type Joining struct {
	// Check is derived from the key and is shown on both sides.
	Check     string    `json:"check"`
	Key       []byte    `json:"key"`
	Code      string    `json:"code"`
	Tenant    string    `json:"tenant"`
	Project   string    `json:"project"`
	Hostname  string    `json:"hostname"`
	Hardware  string    `json:"hardware"`
	OS        string    `json:"os"`
	Remote    string    `json:"remote"`
	Requested time.Time `json:"requested"`
	Seen      time.Time `json:"seen"`
	State     string    `json:"state"`
	Machine   string    `json:"machine,omitempty"`
	// Twin is a registered machine with the same hardware.
	Twin       string `json:"twin,omitempty"`
	Invite     string `json:"invite,omitempty"`
	InviteHash string `json:"invite_hash,omitempty"`
	Address    string `json:"address,omitempty"`
	Credential string `json:"credential,omitempty"`
}

const joinCredential = "join-"

var errJoinDenied = errors.New("кодът за присъединяване е невалиден, изтекъл или изчерпан")

func (s Store) saveJoining(j Joining) error { return files.WriteJSON(s.joinFile(j), j) }

// One file for every code and key, so that a code never gets a place back.
func (s Store) joinFile(j Joining) string { return s.path("joins", j.Code+"-"+j.Check+".json") }

// live tells whether the approval still leads to a registration. Another
// invitation or revoke ends it, and the machine then waits again.
func (j Joining) live(machines []Machine) bool {
	for _, m := range machines {
		if m.ID == j.Machine && j.State == proto.JoinApproved && j.InviteHash != "" {
			return m.InviteHash == j.InviteHash && time.Now().Before(m.InviteExpires) || m.UsedInvite == j.InviteHash && bytes.Equal(m.Key, j.Key)
		}
	}
	return false
}

func (s Store) joinCodes() (map[string]JoinCode, error) {
	codes := map[string]JoinCode{}
	err := files.ReadJSON(s.path("join-codes.json"), &codes)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return codes, err
}

func (s Store) joinings() ([]Joining, error) {
	names, err := filepath.Glob(s.path("joins", "*.json"))
	if err != nil {
		return nil, err
	}
	out := []Joining{}
	for _, n := range names {
		var j Joining
		if err := files.ReadJSON(n, &j); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Requested.Before(out[j].Requested) })
	return out, nil
}

// pruneJoins forgets codes a day after their end, together with everything they left.
func (s Store) pruneJoins(codes map[string]JoinCode, now time.Time) error {
	creds, err := s.credentials()
	if err != nil {
		return err
	}
	changed := false
	for id, c := range codes {
		if now.Before(c.Expires) {
			continue
		}
		if _, found := creds[joinCredential+id]; found {
			delete(creds, joinCredential+id)
			changed = true
		}
		if now.After(c.Expires.Add(24 * time.Hour)) {
			delete(codes, id)
		}
	}
	if changed {
		if err := files.WriteJSON(s.credentialFile(), creds); err != nil {
			return err
		}
	}
	all, err := s.joinings()
	if err != nil {
		return err
	}
	for _, j := range all {
		if _, found := codes[j.Code]; !found {
			if err := os.Remove(s.joinFile(j)); err != nil {
				return err
			}
		}
	}
	return nil
}

// NewJoinCode creates a code for up to max machines of one client.
func (s Store) NewJoinCode(tenant, project, keys string, max int, valid time.Duration) (string, JoinCode, error) {
	c := JoinCode{ID: proto.NewID()[:8], Tenant: tenant, Project: project, Max: max}
	if tenant != "" && !nameRe.MatchString(tenant) {
		return "", c, errors.New("клиентът се пише с малки латински букви, цифри и тире")
	}
	if max < 1 || max > 200 || valid < time.Minute || valid > 30*24*time.Hour {
		return "", c, errors.New("кодът е за 1 до 200 машини и важи най-много 30 дни")
	}
	unlock, err := s.Lock()
	if err != nil {
		return "", c, err
	}
	defer unlock()
	t, err := s.SignedTrust(keys)
	if err != nil {
		return "", c, err
	}
	if err := checkKeys(t, keys); err != nil {
		return "", c, err
	}
	n, err := s.Network()
	if err != nil {
		return "", c, err
	}
	codes, err := s.joinCodes()
	if err != nil {
		return "", c, err
	}
	now := time.Now().UTC()
	if err := s.pruneJoins(codes, now); err != nil {
		return "", c, err
	}
	secret := proto.NewSecret()
	c.Hash, c.Created, c.Expires = hashSecret(secret), now, now.Add(valid)
	doc := proto.JoinCode{V: proto.Version, Code: c.ID, Secret: secret, Trust: t}
	if n != nil {
		doc.Network = &proto.JoinNetwork{Name: n.Name}
		creds, err := s.credentials()
		if err != nil {
			return "", c, err
		}
		var entry credential
		if doc.Network.Credential, entry, err = newCredential(c.Expires); err != nil {
			return "", c, err
		}
		entry.Reusable = true
		creds[joinCredential+c.ID] = entry
		if err := files.WriteJSON(s.credentialFile(), creds); err != nil {
			return "", c, err
		}
	}
	codes[c.ID] = c
	if err := files.WriteJSON(s.path("join-codes.json"), codes); err != nil {
		return "", c, err
	}
	token, err := doc.Encode()
	return token, c, err
}

func bounded(s string, limit int) string {
	r := []rune(strings.ReplaceAll(printable(s), "\n", " "))
	return string(r[:min(len(r), limit)])
}

// Join records a request, or answers one that was already decided. A machine
// keeps its key while it waits, so it always finds its own request.
func (s Store) Join(req proto.JoinRequest, key []byte, remote string) (Joining, error) {
	unlock, err := s.Lock()
	if err != nil {
		return Joining{}, err
	}
	defer unlock()
	codes, err := s.joinCodes()
	if err != nil {
		return Joining{}, err
	}
	now := time.Now().UTC()
	c, found := codes[req.Code]
	if !found || subtle.ConstantTimeCompare([]byte(hashSecret(req.Secret)), []byte(c.Hash)) != 1 {
		return Joining{}, errJoinDenied
	}
	all, err := s.joinings()
	if err != nil {
		return Joining{}, err
	}
	machines, err := s.Machines()
	if err != nil {
		return Joining{}, err
	}
	used, ended := 0, now.After(c.Expires)
	var same *Joining
	for i := range all {
		j := &all[i]
		if j.Code == c.ID {
			used++
		}
		if !bytes.Equal(j.Key, key) {
			continue
		}
		// One key gets one machine, also when it comes back with another code.
		if j.live(machines) {
			j.Seen, j.Remote = now, remote
			return *j, s.saveJoining(*j)
		}
		if j.Code == c.ID {
			same = j
		}
	}
	if ended || same == nil && used >= c.Max {
		return Joining{}, errJoinDenied
	}
	for _, j := range all {
		// The person sees only the newest request of a machine.
		if bytes.Equal(j.Key, key) && j.Code != c.ID && j.State != proto.JoinRejected {
			j.State, j.Invite, j.Credential = proto.JoinRejected, "", ""
			if err := s.saveJoining(j); err != nil {
				return Joining{}, err
			}
		}
	}
	if same != nil {
		if same.State == proto.JoinApproved {
			same.State, same.Machine, same.Invite, same.InviteHash, same.Address, same.Credential = proto.JoinPending, "", "", "", "", ""
		}
		same.Seen, same.Remote = now, remote
		return *same, s.saveJoining(*same)
	}
	j := Joining{
		Check: proto.JoinCheck(key), Key: key, Code: c.ID, Tenant: c.Tenant, Project: c.Project, State: proto.JoinPending,
		Hostname: bounded(req.Hostname, 63), Hardware: bounded(req.Hardware, 64), OS: bounded(req.OS, 100),
		Remote: remote, Requested: now, Seen: now,
	}
	for _, m := range machines {
		if bytes.Equal(m.Key, key) {
			return Joining{}, errors.New("този ключ вече е регистриран")
		}
		if j.Hardware != "" && m.Hardware == j.Hardware {
			j.Twin = m.Ref()
		}
	}
	if err := os.MkdirAll(s.path("joins"), 0o700); err != nil {
		return Joining{}, err
	}
	return j, s.saveJoining(j)
}

// Waiting lists the requests that need a decision.
func (s Store) Waiting() ([]Joining, error) {
	all, err := s.joinings()
	if err != nil {
		return nil, err
	}
	codes, err := s.joinCodes()
	if err != nil {
		return nil, err
	}
	machines, err := s.Machines()
	if err != nil {
		return nil, err
	}
	out := []Joining{}
	for _, j := range all {
		if (j.State == proto.JoinPending || j.State == proto.JoinApproved && !j.live(machines)) && time.Now().Before(codes[j.Code].Expires) {
			j.Key, j.Invite, j.Credential = nil, "", ""
			out = append(out, j)
		}
	}
	return out, nil
}

// joining finds the newest request with this check value.
func (s Store) joining(check string) (Joining, error) {
	raw := strings.ReplaceAll(strings.ToLower(check), "-", "")
	if b, err := hex.DecodeString(raw); err != nil || len(b) != 6 {
		return Joining{}, errors.New("посочете целия код за сверка, например 3f9a-12bc-77de")
	}
	all, err := s.joinings()
	if err != nil {
		return Joining{}, err
	}
	for i := len(all) - 1; i >= 0; i-- {
		if strings.ReplaceAll(all[i].Check, "-", "") == raw {
			return all[i], nil
		}
	}
	return Joining{}, errors.New("няма чакаща машина с такъв код за сверка")
}

// undecided reads a request that may still be approved or rejected. It works
// under the lock, so there is only one decision.
func (s Store) undecided(check string) (Joining, time.Time, error) {
	j, err := s.joining(check)
	if err != nil {
		return j, time.Time{}, err
	}
	machines, err := s.Machines()
	if err != nil {
		return j, time.Time{}, err
	}
	if j.State == proto.JoinRejected || j.live(machines) {
		return j, time.Time{}, errors.New("за тази машина вече има решение")
	}
	codes, err := s.joinCodes()
	if err != nil {
		return j, time.Time{}, err
	}
	c, found := codes[j.Code]
	if !found || time.Now().After(c.Expires) {
		return j, time.Time{}, errors.New("кодът за присъединяване е изтекъл, дайте на машината нов")
	}
	return j, c.Expires, nil
}

// Approve gives a waiting machine an ordinary invitation that only its key can
// use. An empty ref means the name it reported, within the client of the code.
func (s Store) Approve(check, ref, keys string, reinstall bool) (Machine, error) {
	unlock, err := s.Lock()
	if err != nil {
		return Machine{}, err
	}
	defer unlock()
	j, expires, err := s.undecided(check)
	if err != nil {
		return Machine{}, err
	}
	if ref == "" {
		// The machine may name itself. It may not choose a client.
		if ref = strings.ToLower(j.Hostname); !nameRe.MatchString(ref) {
			return Machine{}, errors.New("машината няма подходящо име, посочете --name")
		}
	}
	if !strings.Contains(ref, "/") {
		ref = j.Tenant + "/" + ref
	}
	switch m, err := s.Find(ref); {
	case errors.Is(err, errNoMachine):
	case err != nil:
		return m, err
	case len(m.Key) > 0 && !reinstall:
		return m, fmt.Errorf("вече има %s (%s), посочете друго име с --name или --reinstall, ако е същата машина", m.Ref(), m.Short())
	case m.InviteHash != "" && time.Now().Before(m.InviteExpires) && !bytes.Equal(m.InviteKey, j.Key) && !reinstall:
		return m, fmt.Errorf("%s (%s) вече има покана за друга машина, посочете друго име с --name", m.Ref(), m.Short())
	}
	n, err := s.Network()
	if err != nil {
		return Machine{}, err
	}
	// The answer is kept a day longer than the code, see pruneJoins.
	token, m, err := s.prepareInvite(ref, j.Project, keys, expires.Add(24*time.Hour), j.Key)
	if err != nil {
		return m, err
	}
	j.Invite, j.InviteHash, j.Machine, j.State = token, m.InviteHash, m.ID, proto.JoinApproved
	if n != nil {
		if j.Address, err = networkAddress(m.Number); err != nil {
			return m, err
		}
	}
	creds, err := s.credentials()
	if err != nil {
		return m, err
	}
	if n != nil {
		if j.Credential, creds[m.ID], err = newCredential(time.Now().AddDate(10, 0, 0)); err != nil {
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

func (s Store) Reject(check string) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	j, _, err := s.undecided(check)
	if err != nil {
		return err
	}
	j.State = proto.JoinRejected
	return s.saveJoining(j)
}

func (s *Server) join(w http.ResponseWriter, r *http.Request) {
	key, err := pin.PeerKey(r.TLS)
	if err != nil || len(key) != ed25519.PublicKeySize {
		http.Error(w, "няма ключ на машината", http.StatusForbidden)
		return
	}
	var req proto.JoinRequest
	if !decode(w, r, 16<<10, &req) {
		return
	}
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	j, err := s.Store.Join(req, key, remote)
	if err != nil {
		log.Printf("отказано присъединяване от %s: %v", remote, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	reply(w, proto.JoinResponse{V: proto.Version, State: j.State, Invite: j.Invite, Address: j.Address, Credential: j.Credential})
}
