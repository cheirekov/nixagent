package agent

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

func readNetwork(ctx context.Context, n *proto.NetworkInfo, peers []string) bool {
	links, err := net.Interfaces()
	ok := err == nil
	kinds := linkKinds()
	for _, l := range links {
		if l.Flags&net.FlagLoopback != 0 {
			continue
		}
		v := proto.Interface{Name: l.Name, Kind: interfaceKind(l.Name, kinds[l.Index]), MAC: l.HardwareAddr.String(), Up: l.Flags&net.FlagUp != 0, MTU: l.MTU}
		addrs, err := l.Addrs()
		if err != nil {
			ok = false
		}
		for _, addr := range addrs {
			v.Addrs = append(v.Addrs, addr.String())
		}
		slices.Sort(v.Addrs)
		n.Interfaces = append(n.Interfaces, v)
	}
	slices.SortFunc(n.Interfaces, func(a, b proto.Interface) int { return cmp.Compare(a.Name, b.Name) })
	for _, v := range n.Interfaces {
		kind := vpnKind(v.Name)
		if v.Kind == "wireguard" || kind == "" && v.Kind == "tun" {
			kind = v.Kind
		}
		if kind != "" {
			n.VPNs = append(n.VPNs, proto.VPN{Name: v.Name, Kind: kind, Interface: v.Name, Active: v.Up})
		}
	}
	for _, file := range []string{"route", "ipv6_route"} {
		data, err := os.ReadFile("/proc/net/" + file)
		if err != nil {
			ok = false
			continue
		}
		n.Routes = append(n.Routes, parseRoutes(string(data), file == "ipv6_route")...)
	}
	slices.SortFunc(n.Routes, func(a, b proto.Route) int {
		return cmp.Or(cmp.Compare(a.Dest, b.Dest), cmp.Compare(a.Gateway, b.Gateway), cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.Metric, b.Metric))
	})
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		ok = false
	}
	n.DNS = parseDNS(string(data))
	if slices.Contains(n.DNS, "127.0.0.53") || slices.Contains(n.DNS, "127.0.0.54") {
		data, err = os.ReadFile("/run/systemd/resolve/resolv.conf")
		if err != nil {
			ok = false
		} else {
			n.DNS = parseDNS(string(data))
		}
	}
	established := map[netip.AddrPort]bool{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile("/proc/net/" + name)
		if err != nil {
			ok = false
			continue
		}
		n.Listeners = append(n.Listeners, parseSockets(string(data), name, established)...)
	}
	slices.SortFunc(n.Listeners, func(a, b proto.Listener) int {
		return cmp.Or(cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.Port, b.Port), cmp.Compare(a.User, b.User))
	})
	n.Listeners = slices.Compact(n.Listeners)
	users := listenerUsers()
	for j, l := range n.Listeners {
		if name := users[l.User]; name != "" {
			n.Listeners[j].User = name
		}
	}
	var resolved bool
	n.Meeting, resolved = meeting(ctx, peers, established)
	return ok && resolved
}

type listenerKey struct {
	tcp  bool
	addr netip.AddrPort
}

// listenerNames keeps the last answer, because one missed reading would change
// the inventory twice.
type listenerNames struct {
	sockets  monitor.Sockets
	tcp, udp map[listenerKey]string
}

func (l *listenerNames) read(what int, old map[listenerKey]string) map[listenerKey]string {
	all, _, err := l.sockets.Read(what)
	if err != nil {
		return old
	}
	names := map[listenerKey]string{}
	for _, s := range all {
		k := listenerKey{what == monitor.TCPListeners, s.Local}
		// Several services may share one UDP port. The choice must not change between reports.
		if name, found := names[k]; s.Listen && s.Service != "" && (!found || s.Service < name) {
			names[k] = s.Service
		}
	}
	return names
}

// set adds the service behind each open port.
func (l *listenerNames) set(list []proto.Listener) {
	l.tcp, l.udp = l.read(monitor.TCPListeners, l.tcp), l.read(monitor.UDPAll, l.udp)
	for j := range list {
		ip, err := netip.ParseAddr(list[j].Addr)
		if err != nil {
			continue
		}
		at := netip.AddrPortFrom(ip, uint16(list[j].Port))
		if strings.HasPrefix(list[j].Proto, "tcp") {
			list[j].Service = l.tcp[listenerKey{true, at}]
		} else {
			list[j].Service = l.udp[listenerKey{false, at}]
		}
	}
}

// Only local users. A directory service could delay the report.
func listenerUsers() map[string]string {
	data, _ := os.ReadFile("/etc/passwd")
	users := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.SplitN(line, ":", 4)
		if len(f) > 2 {
			users[f[2]] = f[0]
		}
	}
	return users
}

// ARPHRD_NONE alone cannot distinguish WireGuard from other tunnels.
func linkKinds() map[int]string {
	kinds := map[int]string{}
	data, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return kinds
	}
	msgs, _ := syscall.ParseNetlinkMessage(data)
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		index := int(binary.NativeEndian.Uint32(m.Data[4:8]))
		attrs, _ := syscall.ParseNetlinkRouteAttr(&m)
		for _, a := range attrs {
			if a.Attr.Type == syscall.IFLA_LINKINFO {
				nested := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWLINK}, Data: append(make([]byte, syscall.SizeofIfInfomsg), a.Value...)}
				info, _ := syscall.ParseNetlinkRouteAttr(&nested)
				for _, field := range info {
					if field.Attr.Type == 1 { // IFLA_INFO_KIND
						kinds[index] = strings.TrimRight(string(field.Value), "\x00")
					}
				}
			}
		}
	}
	return kinds
}

func interfaceKind(name, kind string) string {
	dir := filepath.Join("/sys/class/net", name)
	exists := func(file string) bool { _, err := os.Stat(filepath.Join(dir, file)); return err == nil }
	switch {
	case kind == "wireguard" || kind == "tun" || kind == "bridge" || kind == "bond" || kind == "vlan":
		return kind
	case exists("wireless") || exists("phy80211"):
		return "wifi"
	case exists("bridge"):
		return "bridge"
	case exists("bonding"):
		return "bond"
	case exists("tun_flags"):
		return "tun"
	case exists("device"):
		return "ethernet"
	}
	return "virtual"
}

func vpnKind(name string) string {
	name = strings.ToLower(name)
	for _, kind := range []string{"wireguard", "easytier", "tailscale", "zerotier", "netbird", "openvpn", "nebula", "strongswan", "openconnect", "headscale", "mullvad", "nordvpn", "ipsec"} {
		if strings.HasPrefix(name, kind+".") || strings.HasPrefix(name, kind+"-") || strings.HasPrefix(name, kind+"@") || strings.HasPrefix(name, kind+"0") || name == kind {
			return kind
		}
	}
	switch {
	case strings.HasPrefix(name, "tailscaled."):
		return "tailscale"
	case strings.HasPrefix(name, "zerotierone."):
		return "zerotier"
	case strings.HasPrefix(name, "wg-quick") || strings.HasPrefix(name, "wg") && !strings.HasSuffix(name, ".service"):
		return "wireguard"
	case strings.HasPrefix(name, "zt"):
		return "zerotier"
	case strings.HasPrefix(name, "wt0"):
		return "netbird"
	case strings.HasPrefix(name, "nixagent-network."):
		return "easytier"
	}
	return ""
}

func parseDNS(data string) []string {
	var dns []string
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip, err := netip.ParseAddr(f[1]); err == nil {
				dns = append(dns, ip.String())
			}
		}
	}
	slices.Sort(dns)
	return slices.Compact(dns)
}

// Linux prints native-endian 32-bit words in the socket tables and IPv4 routes.
func procIP(s string, native bool) netip.Addr {
	if len(s) != 8 && len(s) != 32 {
		return netip.Addr{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return netip.Addr{}
	}
	if native {
		for j := 0; j < len(b); j += 4 {
			binary.BigEndian.PutUint32(b[j:], binary.NativeEndian.Uint32(b[j:]))
		}
	}
	ip, _ := netip.AddrFromSlice(b)
	return ip
}

func parseRoutes(data string, v6 bool) []proto.Route {
	var out []proto.Route
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		var dest, gw netip.Addr
		var bits int
		var dev string
		var metric, flags string
		if v6 {
			if len(f) < 10 || f[9] == "lo" {
				continue
			}
			prefix, err := strconv.ParseUint(f[1], 16, 8)
			if err != nil {
				continue
			}
			bits = int(prefix)
			dest, gw, dev, metric, flags = procIP(f[0], false), procIP(f[4], false), f[9], f[5], f[8]
		} else {
			if len(f) < 8 || f[0] == "lo" {
				continue
			}
			mask := procIP(f[7], true)
			if !mask.Is4() {
				continue
			}
			b := mask.As4()
			bits, _ = net.IPMask(b[:]).Size()
			dest, gw, dev, metric, flags = procIP(f[1], true), procIP(f[2], true), f[0], f[6], f[3]
		}
		flag, err := strconv.ParseUint(flags, 16, 32)
		if err != nil || flag&1 == 0 || flag&0x200 != 0 {
			continue
		}
		base := 10
		if v6 {
			base = 16
		}
		m, err := strconv.ParseUint(metric, base, 32)
		if err != nil || !dest.IsValid() || !gw.IsValid() || bits > dest.BitLen() {
			continue
		}
		r := proto.Route{Dest: netip.PrefixFrom(dest, bits).String(), Interface: dev, Metric: int(m)}
		if !gw.IsUnspecified() {
			r.Gateway = gw.String()
		}
		out = append(out, r)
	}
	return out
}

func socketAddr(s string) netip.AddrPort {
	host, port, _ := strings.Cut(s, ":")
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(procIP(host, true).Unmap(), uint16(p))
}

func parseSockets(data, name string, established map[netip.AddrPort]bool) []proto.Listener {
	var out []proto.Listener
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		if strings.HasPrefix(name, "tcp") && f[3] == "01" {
			if addr := socketAddr(f[2]); addr.IsValid() {
				established[addr] = true
			}
			continue
		}
		if strings.HasPrefix(name, "tcp") && f[3] != "0A" || strings.HasPrefix(name, "udp") && f[3] != "07" {
			continue
		}
		addr := socketAddr(f[1])
		if addr.IsValid() && addr.Port() != 0 {
			out = append(out, proto.Listener{Proto: name, Addr: addr.Addr().String(), Port: int(addr.Port()), User: f[7]})
		}
	}
	return out
}

func meeting(ctx context.Context, peers []string, established map[netip.AddrPort]bool) ([]string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out []string
	ok := true
	for _, peer := range peers {
		if !proto.ValidPeer(peer) {
			continue
		}
		u, _ := url.Parse(peer)
		if u.Scheme != "tcp" && u.Scheme != "ws" && u.Scheme != "wss" {
			continue
		}
		port, _ := strconv.ParseUint(u.Port(), 10, 16)
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		if err != nil {
			ok = false
			continue
		}
		for _, ip := range ips {
			if established[netip.AddrPortFrom(ip.Unmap(), uint16(port))] {
				out = append(out, peer)
				break
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), ok
}
