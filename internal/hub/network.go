package hub

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

// Network is an optional EasyTier network that only connects agents to the hub.
// It has no interface on the machines. Each one gets a local port that leads to
// the hub, and nobody can open a connection to a machine through it.
// The secret stays with the hub. Every machine has its own credential.
type Network struct {
	V      int      `json:"v"`
	Name   string   `json:"name"`
	Secret string   `json:"secret"`
	Peers  []string `json:"peers"`
}

const (
	NetworkPort  = 11020
	NetworkHub   = "10.199.0.1"
	NetworkLocal = "127.0.0.1:17443"
)

// A cache address and key go into a public file. The same expressions are in
// nix2office. Only known parameters are accepted, and a long part of the path is
// refused, because some caches put an access token there.
const (
	cacheParam = "(?:(?:region|scheme|profile|priority)=[A-Za-z0-9._-]{1,24}|endpoint=(?:https?://)?" + proto.HostPort + ")"
)

var (
	cacheURL = regexp.MustCompile("^(?:https?|s3)://" + proto.HostPort + "(?:/[A-Za-z0-9._~-]{1,24})*/?(?:\\?" + cacheParam + "(?:&" + cacheParam + ")*)?$")
	cacheKey = regexp.MustCompile("^[A-Za-z0-9._-]{1,64}:[A-Za-z0-9+/]{43}=$")
)

// CheckCache refuses anything that could carry a password into a public file.
// The errors never repeat the value.
func CheckCache(c ProfileCache) error {
	bad := errors.New("адресът на кеша е публичен и не може да съдържа парола, дълъг код в пътя или непознати параметри")
	if !cacheURL.MatchString(c.URL) {
		return bad
	}
	_, query, _ := strings.Cut(c.URL, "?")
	seen := map[string]bool{}
	for _, p := range strings.Split(query, "&") {
		name, _, _ := strings.Cut(p, "=")
		if seen[name] {
			return bad
		}
		seen[name] = true
	}
	if !cacheKey.MatchString(c.Key) {
		return errors.New("ключът на кеша трябва да е публичният, като cache-1:...=")
	}
	return nil
}

func networkAddress(n int) (string, error) {
	if n < 2 || n > 65000 {
		return "", errors.New("машината няма номер за служебната мрежа")
	}
	return fmt.Sprintf("10.199.%d.%d", n/256, n%256), nil
}

func (s Store) Network() (*Network, error) {
	var n Network
	err := files.ReadJSON(s.path("network.json"), &n)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	// Before version 2 every machine knew the secret, which now belongs to the hub alone.
	if err == nil && n.V != 2 {
		err = errors.New("служебната мрежа е от стара версия с обща тайна, преместете network.json и я създайте отново")
	}
	return &n, err
}

// SetNetwork creates the service network or changes the addresses of an existing one.
func (s Store) SetNetwork(peers []string) (*Network, error) {
	unlock, err := s.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.setNetwork(peers)
}

// The caller holds the store lock, including any relay registry changes.
func (s Store) setNetwork(peers []string) (*Network, error) {
	if len(peers) > 8 {
		return nil, errors.New("посочете от 1 до 8 адреса за среща")
	}
	for _, p := range peers {
		// These addresses become public, and an error must not repeat a password.
		if !proto.ValidPeer(p) {
			return nil, fmt.Errorf("адресът за среща трябва да е само като tcp://hub.example.com:%d", NetworkPort)
		}
	}
	n, err := s.Network()
	if err != nil {
		return nil, err
	}
	if n == nil {
		n = &Network{V: 2, Name: "nixagent-" + proto.NewID()[:8], Secret: proto.NewSecret()}
	}
	n.Peers = peers
	return n, files.WriteJSON(s.path("network.json"), n)
}

// credential is one entry of EasyTier's own credential file. Only the public half is kept.
type credential struct {
	Pubkey    string   `json:"pubkey"`
	Secret    string   `json:"secret"`
	Groups    []string `json:"groups"`
	Relay     bool     `json:"allow_relay"`
	CIDRs     []string `json:"allowed_proxy_cidrs"`
	Reusable  bool     `json:"reusable"`
	Expiry    int64    `json:"expiry_unix"`
	CreatedAt int64    `json:"created_at_unix"`
}

func (s Store) credentialFile() string { return s.path("network-credentials.json") }

func (s Store) credentials() (map[string]credential, error) {
	out := map[string]credential{}
	err := files.ReadJSON(s.credentialFile(), &out)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil && out == nil {
		err = errors.New("network-credentials.json е повреден")
	}
	return out, err
}

func newCredential(expires time.Time) (string, credential, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", credential{}, err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), credential{
		Pubkey: base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), Groups: []string{}, CIDRs: []string{},
		Expiry: expires.Unix(), CreatedAt: time.Now().Unix(),
	}, nil
}

// setCredential replaces the network access of a machine that still has this
// invitation. An empty invitation removes the access.
func (s Store) setCredential(machine, invite string) (string, error) {
	unlock, err := s.Lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	// Another command may have revoked or packed the machine in the meantime.
	if m, err := s.Find(machine); err != nil {
		return "", err
	} else if m.InviteHash != invite {
		if invite != "" {
			return "", errors.New("машината е променена от друга команда, повторете")
		}
		return "", nil
	}
	return s.changeCredential(machine, invite != "")
}

// changeCredential works under the lock.
func (s Store) changeCredential(machine string, issue bool) (string, error) {
	all, err := s.credentials()
	if err != nil {
		return "", err
	}
	if _, found := all[machine]; !found && !issue {
		return "", nil
	}
	delete(all, machine)
	secret := ""
	if issue {
		// The end is revocation. EasyTier only requires some date.
		if secret, all[machine], err = newCredential(time.Now().AddDate(10, 0, 0)); err != nil {
			return "", err
		}
	}
	return secret, files.WriteJSON(s.credentialFile(), all)
}

// ServeNetwork runs EasyTier and restarts it when a machine is added or revoked
// and when the meeting addresses change.
// Its own portal could do that without a restart, but it also shows the secrets.
func (s Store) ServeNetwork(ctx context.Context, bin, port string) error {
	var n *Network
	settings := func() ([]byte, error) {
		var err error
		if n, err = s.Network(); err != nil {
			return nil, err
		}
		if n == nil {
			return nil, errors.New("няма служебна мрежа, създайте я с nixagentctl network")
		}
		all, err := s.credentials()
		if err != nil {
			return nil, err
		}
		out := map[string]string{}
		for id, c := range all {
			out[id] = c.Pubkey
		}
		return json.Marshal([]any{n, out})
	}
	for ctx.Err() == nil {
		used, err := settings()
		if err != nil {
			return err
		}
		args, env := n.Command(port, s.credentialFile())
		cmd := exec.Command(bin, args[1:]...)
		cmd.Env, cmd.Stdout, cmd.Stderr = env, os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		pidFile := s.path("network.pid")
		if err := files.WriteJSON(pidFile, cmd.Process.Pid); err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			return err
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		for changed := false; !changed; {
			select {
			case err := <-done:
				os.Remove(pidFile)
				return fmt.Errorf("EasyTier спря: %v", err)
			case <-ctx.Done():
				changed = true
			case <-time.After(time.Second):
				// An unreadable list stops the network, because it may hide a revocation.
				now, err := settings()
				changed = err != nil || !bytes.Equal(now, used)
			}
		}
		os.Remove(pidFile)
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}
	return nil
}

// Command runs the hub's side. The secret goes through the environment, which
// other users cannot read. Only the port of the hub is reachable.
func (n Network) Command(port, credentials string) (args, env []string) {
	args = []string{"easytier-core", "--network-name", n.Name, "--private-mode", "true", "--no-tun", "true",
		"--secure-mode", "true", "--credential-file", credentials,
		"--ipv4", NetworkHub + "/16", "--disable-upnp", "true",
		// Machines meet only here, so nobody asks public servers for its address.
		"--disable-p2p", "true", "--disable-udp-hole-punching", "true", "--disable-tcp-hole-punching", "true",
		"--stun-servers", "", "--stun-servers-v6", "", "--tcp-stun-servers", "",
		"--listeners", fmt.Sprintf("tcp://0.0.0.0:%d", NetworkPort), fmt.Sprintf("udp://0.0.0.0:%d", NetworkPort),
		"--tcp-whitelist", port, "--udp-whitelist", "1",
		"--rpc-portal", "127.0.0.1:15898", "--rpc-portal-whitelist", "192.0.2.1/32", "--console-log-level", "error"}
	// The hub connects out as well when the meeting point is another server.
	for _, p := range n.Peers {
		args = append(args, "--peers", p)
	}
	return args, append(os.Environ(), "ET_NETWORK_SECRET="+n.Secret)
}

// Profile is the public half of a machine's access files. It may be committed.
type Profile struct {
	Notices []string        `json:"notices,omitempty"`
	V       int             `json:"v"`
	Name    string          `json:"name"`
	Mode    string          `json:"mode"`
	Cache   *ProfileCache   `json:"cache,omitempty"`
	Network *ProfileNetwork `json:"network,omitempty"`
}

// ProfileCache is where approved systems are downloaded from.
type ProfileCache struct {
	URL string `json:"url"`
	Key string `json:"key"`
}

type ProfileNetwork struct {
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Hub     string   `json:"hub"`
	Local   string   `json:"local"`
	Peers   []string `json:"peers"`
}

// noticeSources are the independent channels from the last signed notice.
func (s Store) noticeSources(keys string) ([]string, error) {
	c, err := s.Carrier()
	if err != nil || c == nil || c.Notice == nil {
		return nil, err
	}
	t, err := s.SignedTrust(keys)
	if err != nil {
		return nil, err
	}
	n, err := proto.OpenNotice(t.Operator, *c.Notice)
	return n.Sources, err
}

// JoinProfile is the public half for machines that have no name yet. Their
// addresses come after approval.
func (s Store) JoinProfile(mode, keys string) (Profile, error) {
	p := Profile{V: 1, Mode: mode}
	var err error
	if p.Notices, err = s.noticeSources(keys); err != nil {
		return p, err
	}
	n, err := s.Network()
	if err == nil && n != nil {
		p.Network = &ProfileNetwork{Name: n.Name, Hub: NetworkHub + ":7443", Local: NetworkLocal, Peers: n.Peers}
	}
	return p, err
}

// Secrets is the private half. It belongs in SOPS or another secret store.
type Secrets struct {
	Invite        string `json:"invite"`
	NetworkSecret string `json:"network-secret,omitempty"`
}

const (
	ProfileFile = "nixagent.json"
	SecretsFile = "nixagent-secret.json"
)

// Pack writes everything one machine needs to find this hub.
func (s Store) Pack(name, project, mode string, cache *ProfileCache, keys, dir string, valid time.Duration) (Machine, error) {
	if cache != nil {
		if err := CheckCache(*cache); err != nil {
			return Machine{}, err
		}
	}
	n, err := s.Network()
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
		if sec.NetworkSecret, err = s.setCredential(m.ID, m.InviteHash); err != nil {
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
