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

// newNetworkKey makes the access of one machine. The registry needs only the
// public half.
func newNetworkKey() (secret, pubkey string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// newCredential decides itself what the key may do.
func newCredential(pubkey string, expires time.Time) (credential, error) {
	if raw, err := base64.StdEncoding.DecodeString(pubkey); err != nil || len(raw) != 32 {
		return credential{}, errors.New("невалиден ключ за служебната мрежа")
	}
	return credential{Pubkey: pubkey, Groups: []string{}, CIDRs: []string{}, Expiry: expires.Unix(), CreatedAt: time.Now().Unix()}, nil
}

// The end of a machine's access is revocation. EasyTier only requires some date.
func machineAccess() time.Time { return time.Now().AddDate(10, 0, 0) }

// PutNetworkKey replaces the network access of a machine that still has this
// invitation.
func (s Store) PutNetworkKey(id, invite, pubkey string) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	// Another command may have revoked or packed the machine in the meantime.
	m, err := s.byID(id)
	if err != nil {
		return err
	}
	if invite == "" || m.InviteHash != invite {
		return errors.New("машината е променена от друга команда, повторете")
	}
	all, err := s.credentials()
	if err != nil {
		return err
	}
	if all[m.ID], err = newCredential(pubkey, machineAccess()); err != nil {
		return err
	}
	return files.WriteJSON(s.credentialFile(), all)
}

// dropCredential removes the network access of a revoked machine.
func (s Store) dropCredential(id string) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	// Another command may have invited it again in the meantime.
	if m, err := s.byID(id); err != nil || m.InviteHash != "" {
		return err
	}
	all, err := s.credentials()
	if err != nil {
		return err
	}
	if _, found := all[id]; !found {
		return nil
	}
	delete(all, id)
	return files.WriteJSON(s.credentialFile(), all)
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

// Secrets is the private half. It belongs in SOPS or another secret store.
type Secrets struct {
	Invite        string `json:"invite"`
	NetworkSecret string `json:"network-secret,omitempty"`
}

const (
	ProfileFile = "nixagent.json"
	SecretsFile = "nixagent-secret.json"
)
