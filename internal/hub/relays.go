package hub

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

type Relay struct {
	MachineID string                 `json:"machine_id,omitempty"`
	Name      string                 `json:"name"`
	Addresses []string               `json:"addresses"`
	Note      string                 `json:"note,omitempty"`
	Added     time.Time              `json:"added"`
	Status    map[string]RelayStatus `json:"status,omitempty"`
}

type RelayStatus struct {
	ConnectionsIncomplete bool      `json:"connections_incomplete,omitempty"`
	Stale                 bool      `json:"stale,omitempty"`
	Checked               time.Time `json:"checked"`
	// Measured is the last own probe. A live connection of the network needs few.
	Measured    time.Time `json:"measured"`
	Since       time.Time `json:"since"`
	LastSuccess time.Time `json:"last_success"`
	LastError   string    `json:"last_error,omitempty"`
	LatencyMS   int64     `json:"latency_ms"`
	Connected   bool      `json:"connected"`
}

func (s Store) Relays() ([]Relay, error) {
	unlock, err := s.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	list, err := s.relays()
	if err != nil {
		return nil, err
	}
	var status map[string]RelayStatus
	if err := files.ReadJSON(s.path("relay-status.json"), &status); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for i, r := range list {
		list[i].Status = map[string]RelayStatus{}
		for _, a := range r.Addresses {
			if v, ok := status[a]; ok {
				if time.Since(v.Checked) > 2*time.Minute || time.Until(v.Checked) > time.Minute {
					v.Stale = true
					v.Connected = false
				}
				list[i].Status[a] = v
			}
		}
	}
	return list, nil
}

// network.json is authoritative, including after a manual network --peers.
func (s Store) relays() ([]Relay, error) {
	n, err := s.Network()
	if err != nil {
		return nil, err
	}
	return s.registeredRelays(n)
}

func (s Store) registeredRelays(n *Network) ([]Relay, error) {
	if n == nil {
		return []Relay{}, nil
	}
	var registry []Relay
	if err := files.ReadJSON(s.path("relays.json"), &registry); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	list := []Relay{}
	seen := map[string]bool{}
	for _, r := range registry {
		r.Status = nil
		r.Addresses = slices.DeleteFunc(r.Addresses, func(a string) bool { return !slices.Contains(n.Peers, a) })
		for _, a := range r.Addresses {
			seen[a] = true
		}
		if len(r.Addresses) > 0 {
			list = append(list, r)
		}
	}
	hosts := map[string]int{}
	for _, a := range n.Peers {
		if seen[a] {
			continue
		}
		if !proto.ValidPeer(a) {
			return nil, errors.New("невалиден адрес за среща")
		}
		seen[a] = true
		u, _ := url.Parse(a)
		host := strings.ToLower(u.Hostname())
		i, ok := hosts[host]
		if !ok {
			i = len(list)
			hosts[host] = i
			list = append(list, Relay{})
		}
		list[i].Addresses = append(list[i].Addresses, a)
	}
	return list, nil
}

func (s Store) AddRelay(name string, addresses []string, note string) error {
	return s.AddRelayForMachine(name, addresses, note, "")
}

// Resolve the reference once so later renames cannot change traffic attribution.
func (s Store) AddRelayForMachine(name string, addresses []string, note, ref string) error {
	if !nameRe.MatchString(name) || len(note) > 256 || monitor.Printable(note) != note || len(addresses) == 0 || len(addresses) > 8 {
		return errors.New("проверете името, бележката и адресите за среща")
	}
	for i, a := range addresses {
		if !proto.ValidPeer(a) || !(strings.HasPrefix(a, "tcp://") || strings.HasPrefix(a, "wss://")) || slices.Contains(addresses[:i], a) {
			return errors.New("посочете различни адреси като tcp://relay.example.com:44556 или wss://relay.example.com:44557")
		}
	}
	return s.changeRelay(name, addresses, note, ref, false)
}

func (s Store) RemoveRelay(name string, force bool) error {
	if !nameRe.MatchString(name) {
		return errors.New("посочете име на сървъра")
	}
	return s.changeRelay(name, nil, "", "", force)
}

func (s Store) changeRelay(name string, addresses []string, note, ref string, force bool) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	n, err := s.Network()
	if err != nil {
		return err
	}
	list, err := s.registeredRelays(n)
	if err != nil {
		return err
	}
	registry := []Relay{}
	var peers []string
	if n != nil {
		peers = slices.Clone(n.Peers)
	}
	found := false
	for _, r := range list {
		if r.Name == name {
			if addresses != nil {
				return errors.New("вече има сървър с това име")
			}
			found = true
			peers = slices.DeleteFunc(peers, func(a string) bool { return slices.Contains(r.Addresses, a) })
			continue
		}
		for _, a := range r.Addresses {
			if r.Name != "" && slices.Contains(addresses, a) {
				return errors.New("адресът вече е записан при друг сървър")
			}
		}
		if r.Name != "" {
			registry = append(registry, r)
		}
	}
	if addresses != nil {
		var machineID string
		if ref != "" {
			m, err := s.Find(ref)
			if err != nil {
				return err
			}
			machineID = m.ID
		}
		registry = append(registry, Relay{Name: name, MachineID: machineID, Addresses: addresses, Note: note, Added: time.Now().UTC()})
		for _, a := range addresses {
			if !slices.Contains(peers, a) {
				peers = append(peers, a)
			}
		}
	} else if !found {
		return errors.New("няма сървър с това име")
	}
	if n != nil && !force {
		if err := s.guardRelayRotation(n, peers, addresses == nil); err != nil {
			return err
		}
	}
	if len(peers) > 8 {
		return errors.New("служебната мрежа допуска до 8 адреса за среща")
	}
	// network.json owns connectivity. On a partial write a removed address
	// can only reappear as unnamed, never as an extra network peer.
	path := s.path("relays.json")
	if err := files.WriteJSON(path, registry); err != nil {
		return err
	}
	if _, err = s.setNetwork(peers); err != nil {
		old := slices.DeleteFunc(list, func(r Relay) bool { return r.Name == "" })
		return errors.Join(err, files.WriteJSON(path, old))
	}
	return nil
}

// Before the first signed notice, packs and join profiles contain the
// network peers in effect at issue time. Keep the oldest observed set for
// this network across CLI invocations. Older individual profiles are unknown.
type relayBaseline struct {
	Network string
	Peers   []string
}

func (s Store) guardRelayRotation(n *Network, next []string, removing bool) error {
	path := s.path("relay-bootstrap.json")
	var first relayBaseline
	if err := files.ReadJSON(path, &first); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if first.Network != n.Name || len(first.Peers) == 0 {
		first = relayBaseline{n.Name, n.Peers}
		if len(n.Peers) > 0 {
			if err := files.WriteJSON(path, first); err != nil {
				return err
			}
		}
	}
	if !removing {
		return nil
	}

	known := first.Peers
	source := "Няма подписано известие. Сравнявам с първите известни адреси на мрежата. По-старите профили може да се различават."
	c, err := s.Carrier()
	if err != nil {
		return err
	}
	if c != nil && c.Notice != nil {
		trust, err := s.Trust()
		if err != nil {
			return err
		}
		var signer proto.Trust
		if c.Trust == nil || proto.Open(proto.DomainTrust, trust.Trust.Recovery, *c.Trust, &signer) != nil || signer.Seq > trust.Trust.Seq {
			return errors.New("не може да се провери подписът на последното известие")
		}
		doc, err := proto.OpenNotice(signer.Operator, *c.Notice)
		if err != nil {
			return err
		}
		if doc.Network == n.Name {
			known = doc.Peers
			source = "Не остава адрес от последното подписано известие."
		}
	}
	if len(next) == 0 || !slices.ContainsFunc(known, func(a string) bool { return slices.Contains(next, a) }) {
		return errors.New(source + " Първо добавете новия сървър с relay add, изпълнете nixagentctl notice, изчакайте машините да го приемат и тогава изпълнете relay remove. За принудително премахване посочете --force.")
	}
	return nil
}

func (s Store) probeRelays(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.checkRelays(ctx); err != nil && ctx.Err() == nil {
			log.Printf("проверка на адресите за среща: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func networkProcess(pid int) bool {
	// A stale PID file can survive a hard stop. Avoid reporting another process.
	return monitor.FirstLine("/proc/"+strconv.Itoa(pid)+"/comm") == "easytier-core"
}

func (s Store) checkRelays(ctx context.Context) error {
	n, err := s.Network()
	if err != nil || n == nil {
		return err
	}
	var old map[string]RelayStatus
	if err := files.ReadJSON(s.path("relay-status.json"), &old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var pid int
	connected := map[netip.AddrPort]bool{}
	incomplete := false
	if files.ReadJSON(s.path("network.pid"), &pid) == nil && pid > 0 && networkProcess(pid) {
		connections, complete := monitor.RelayConnections(pid)
		incomplete = !complete
		for _, c := range connections {
			connected[c.Remote] = true
		}
	}
	status := map[string]RelayStatus{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, a := range n.Peers[:min(8, len(n.Peers))] {
		if !proto.ValidPeer(a) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := probeRelay(ctx, a, old[a], connected)
			v.ConnectionsIncomplete = incomplete
			mu.Lock()
			status[a] = v
			mu.Unlock()
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return files.WriteJSON(s.path("relay-status.json"), status)
}

func probeRelay(ctx context.Context, address string, prev RelayStatus, connected map[netip.AddrPort]bool) RelayStatus {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	u, _ := url.Parse(address)
	port, _ := strconv.ParseUint(u.Port(), 10, 16)
	v := RelayStatus{Checked: start.UTC(), Since: prev.Since, LastSuccess: prev.LastSuccess}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	for _, ip := range ips {
		if connected[netip.AddrPortFrom(ip.Unmap(), uint16(port))] {
			v.Connected = true
		}
	}
	v.Measured = v.Checked
	switch {
	case v.Connected && prev.LastError == "" && prev.LatencyMS > 0 && v.Checked.Sub(prev.Measured) < time.Hour:
		// Every probe leaves an error in the journal of the relay.
		v.LatencyMS, v.LastSuccess, v.Measured = prev.LatencyMS, v.Checked, prev.Measured
		return v
	case u.Scheme != "tcp" && u.Scheme != "wss":
		v.LastError = "няма проверка за този протокол"
	case err != nil:
		v.LastError = "името не се намира"
	default:
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			v.LastError = "няма TCP връзка"
		} else {
			defer conn.Close()
			if u.Scheme == "wss" {
				// Self-signed. Measure TLS availability only, never authenticate a relay this way.
				client := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true})
				if client.HandshakeContext(ctx) != nil {
					v.LastError = "неуспешна TLS връзка"
				}
			}
		}
	}
	if v.LastError == "" {
		v.LatencyMS = max(1, time.Since(start).Milliseconds())
		v.LastSuccess = v.Checked
	}
	if prev.LastError != v.LastError || v.Since.IsZero() {
		v.Since = v.Checked
	}
	return v
}
