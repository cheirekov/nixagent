package monitor

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Socket is what the kernel tells any user about one socket. Nothing here needs
// root, and no packet is read.
type Socket struct {
	Cookie  uint64
	Listen  bool
	Local   netip.AddrPort
	Remote  netip.AddrPort
	UID     uint32
	Service string
	// Rx and Tx are the payload bytes of a TCP connection since it was opened.
	Rx, Tx uint64
}

const (
	diagFamily   = 4 // NETLINK_SOCK_DIAG
	diagRequest  = 20
	diagInfo     = 2
	diagCgroup   = 21
	diagBody     = 72
	tcpOpen      = 1
	tcpListen    = 10
	maxSockets   = 20000
	cgroupMount  = "/sys/fs/cgroup"
	tcpInfoAcked = 120
	tcpInfoRecv  = 128
)

// Sockets reads the socket tables and remembers the names of the control groups.
type Sockets struct{ groups map[uint64]string }

// Read returns TCP listeners and connections, or all UDP sockets.
func (s *Sockets) Read(tcp bool) ([]Socket, error) {
	var out []Socket
	groups := map[int]uint64{}
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		protocol, states := uint8(syscall.IPPROTO_TCP), uint32(1<<tcpOpen|1<<tcpListen)
		if !tcp {
			protocol, states = syscall.IPPROTO_UDP, 0xffffffff
		}
		err := diag(family, protocol, states, func(b []byte) {
			if v, group, ok := parseDiag(b); ok && len(out) < maxSockets {
				v.Listen = v.Listen || !tcp && !v.Remote.Addr().IsValid()
				groups[len(out)] = group
				out = append(out, v)
			}
		})
		if err != nil {
			return nil, err
		}
	}
	scanned := false
	for i, id := range groups {
		if id == 0 {
			continue
		}
		name, known := s.groups[id]
		if !known && !scanned {
			s.scan()
			scanned = true
			name = s.groups[id]
		}
		if !known && s.groups[id] == "" {
			// Another container or a service that has just ended. Do not look again.
			s.groups[id] = ""
		}
		out[i].Service = name
	}
	return out, nil
}

// The id of a control group is the inode of its directory.
func (s *Sockets) scan() {
	s.groups = map[uint64]string{}
	_ = filepath.WalkDir(cgroupMount, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		var st syscall.Stat_t
		if syscall.Stat(path, &st) == nil {
			s.groups[st.Ino] = unitName(strings.TrimPrefix(path, cgroupMount))
		}
		return nil
	})
}

var (
	scopePID    = regexp.MustCompile(`-[0-9]+\.scope$`)
	containerID = regexp.MustCompile(`^(docker|libpod|cri-containerd)-([0-9a-f]{12})[0-9a-f]+\.scope$`)
)

// unitName is the innermost systemd unit of a control group. The process number
// in the names of desktop programs is dropped, because it changes on every start.
func unitName(path string) string {
	parts := strings.Split(path, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		if m := containerID.FindStringSubmatch(p); m != nil {
			return m[1] + "-" + m[2]
		}
		if strings.HasSuffix(p, ".service") {
			return p
		}
		if strings.HasSuffix(p, ".scope") {
			return scopePID.ReplaceAllString(p, ".scope")
		}
	}
	return ""
}

func parseDiag(b []byte) (Socket, uint64, bool) {
	var s Socket
	if len(b) < diagBody {
		return s, 0, false
	}
	addr := func(at int) netip.Addr {
		if b[0] == syscall.AF_INET {
			return netip.AddrFrom4([4]byte(b[at : at+4]))
		}
		return netip.AddrFrom16([16]byte(b[at : at+16])).Unmap()
	}
	s.Listen = b[1] == tcpListen
	s.Local = netip.AddrPortFrom(addr(8), binary.BigEndian.Uint16(b[4:]))
	if port := binary.BigEndian.Uint16(b[6:]); port != 0 {
		s.Remote = netip.AddrPortFrom(addr(24), port)
	}
	s.Cookie = binary.NativeEndian.Uint64(b[44:])
	s.UID = binary.NativeEndian.Uint32(b[64:])
	var group uint64
	for rest := b[diagBody:]; len(rest) >= 4; {
		size, kind := int(binary.NativeEndian.Uint16(rest)), binary.NativeEndian.Uint16(rest[2:])
		if size < 4 || size > len(rest) {
			break
		}
		value := rest[4:size]
		switch {
		case kind == diagCgroup && len(value) >= 8:
			group = binary.NativeEndian.Uint64(value)
		case kind == diagInfo && len(value) >= tcpInfoRecv+8:
			s.Tx = binary.NativeEndian.Uint64(value[tcpInfoAcked:])
			s.Rx = binary.NativeEndian.Uint64(value[tcpInfoRecv:])
		}
		rest = rest[min(len(rest), (size+3)&^3):]
	}
	return s, group, true
}

func diag(family, protocol uint8, states uint32, each func([]byte)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, diagFamily)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	// The kernel answers at once. The limit only guards against a lost message.
	limit := syscall.NsecToTimeval((2 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &limit); err != nil {
		return err
	}
	req := make([]byte, syscall.NLMSG_HDRLEN+56)
	binary.NativeEndian.PutUint32(req, uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], diagRequest)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	body := req[syscall.NLMSG_HDRLEN:]
	body[0], body[1], body[2] = family, protocol, 1<<(diagInfo-1)
	binary.NativeEndian.PutUint32(body[4:], states)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if a, ok := from.(*syscall.SockaddrNetlink); !ok || a.Pid != 0 {
			continue
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(m.Data)); code < 0 {
						return syscall.Errno(-code)
					}
				}
				return errors.New("неочакван отговор от ядрото")
			case diagRequest:
				each(m.Data)
			}
		}
	}
}
