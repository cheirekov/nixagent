package monitor

import (
	"cmp"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

const maxConnections = 60

// parseCounters reads /proc/net/dev.
func parseCounters(data string) []proto.NetCounter {
	var out []proto.NetCounter
	for _, line := range strings.Split(data, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || len(f) < 16 {
			continue
		}
		rx, err1 := strconv.ParseUint(f[0], 10, 64)
		tx, err2 := strconv.ParseUint(f[8], 10, 64)
		if name = strings.TrimSpace(name); err1 == nil && err2 == nil && name != "lo" {
			out = append(out, proto.NetCounter{Name: name, Rx: rx, Tx: tx})
		}
	}
	return out
}

func counters() []proto.NetCounter {
	data, _ := os.ReadFile("/proc/net/dev")
	return parseCounters(string(data))
}

// Traffic adds up the real network cards. Bridges and tunnels would count the
// same bytes again.
func Traffic() *proto.Traffic {
	t := proto.Traffic{Cards: []string{}}
	found := false
	for _, c := range counters() {
		if _, err := os.Stat(filepath.Join("/sys/class/net", c.Name, "device")); err == nil {
			t.Rx, t.Tx, found = t.Rx+c.Rx, t.Tx+c.Tx, true
			t.Cards = append(t.Cards, c.Name)
		}
	}
	if !found {
		return nil
	}
	t.Cards = t.Cards[:min(len(t.Cards), 32)]
	slices.Sort(t.Cards)
	return &t
}

// Connections compares two readings to get the current speed.
type Connections struct {
	sockets  Sockets
	users    map[string]string
	last     time.Time
	open     map[uint64]Socket
	counters map[string]proto.NetCounter
}

func (c *Connections) Sample() (proto.ProcessSample, error) {
	now := time.Now()
	s := proto.ProcessSample{Time: now.UTC()}
	all, full, err := c.sockets.Read(TCPAll)
	if err != nil {
		return s, err
	}
	if c.users == nil {
		c.users = localUsers()
	}
	seconds := 0.0
	if !c.last.IsZero() {
		seconds = now.Sub(c.last).Seconds()
	}
	s.Partial = !full
	// Without a complete earlier reading an old connection would look new, and
	// everything it ever moved would count as the current speed.
	if c.open == nil {
		s.Connections, s.Total = group(all, nil, c.users, 0)
	} else {
		s.Connections, s.Total = group(all, c.open, c.users, seconds)
	}
	c.last, c.open = now, nil
	if full {
		c.open = map[uint64]Socket{}
		for _, v := range all {
			c.open[v.Cookie] = v
		}
	}
	before := c.counters
	c.counters = map[string]proto.NetCounter{}
	for _, v := range counters() {
		c.counters[v.Name] = v
		if old, ok := before[v.Name]; ok && seconds > 0 {
			v.RxRate, v.TxRate = rate(v.Rx, old.Rx, seconds), rate(v.Tx, old.Tx, seconds)
		}
		if v.Rx+v.Tx > 0 && len(s.Interfaces) < 32 {
			s.Interfaces = append(s.Interfaces, v)
		}
	}
	return s, nil
}

func rate(now, before uint64, seconds float64) float64 {
	if now < before || seconds <= 0 {
		return 0
	}
	return float64(now-before) / seconds
}

// group joins the connections of one service with one remote side. It returns
// the busiest groups and the number of all connections outside this machine.
func group(all []Socket, before map[uint64]Socket, users map[string]string, seconds float64) ([]proto.Connection, int) {
	type key struct {
		remote  netip.Addr
		port    uint16
		in      bool
		service string
		uid     uint32
	}
	listening := map[netip.AddrPort]bool{}
	for _, s := range all {
		if s.Listen {
			listening[s.Local] = true
		}
	}
	accepted := func(at netip.AddrPort) bool {
		return listening[at] || listening[netip.AddrPortFrom(netip.IPv6Unspecified(), at.Port())] ||
			at.Addr().Is4() && listening[netip.AddrPortFrom(netip.IPv4Unspecified(), at.Port())]
	}
	found, total := map[key]*proto.Connection{}, 0
	for _, s := range all {
		if s.Listen || !s.Remote.IsValid() || s.Remote.Addr().IsLoopback() || s.Remote.Addr() == s.Local.Addr() {
			continue
		}
		total++
		k := key{s.Remote.Addr(), s.Remote.Port(), accepted(s.Local), s.Service, s.UID}
		if k.in {
			k.port = s.Local.Port()
		}
		v := found[k]
		if v == nil {
			id := strconv.FormatUint(uint64(s.UID), 10)
			user := cmp.Or(users[id], id)
			v = &proto.Connection{In: k.in, Remote: k.remote.String(), Port: int(k.port), Service: s.Service, User: user}
			found[k] = v
		}
		v.Count++
		v.Rx, v.Tx = v.Rx+s.Rx, v.Tx+s.Tx
		// A connection opened between the two readings has moved all its bytes since then.
		old := before[s.Cookie]
		v.RxRate += rate(s.Rx, old.Rx, seconds)
		v.TxRate += rate(s.Tx, old.Tx, seconds)
	}
	out := []proto.Connection{}
	for _, v := range found {
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b proto.Connection) int {
		return cmp.Or(cmp.Compare(b.RxRate+b.TxRate, a.RxRate+a.TxRate), cmp.Compare(b.Rx+b.Tx, a.Rx+a.Tx),
			cmp.Compare(a.Remote, b.Remote), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Service, b.Service))
	})
	return out[:min(len(out), maxConnections)], total
}
