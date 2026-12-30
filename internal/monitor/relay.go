package monitor

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

const RelayFile = "/run/nixagent-relay/status.json"

// Only accept the compact wire format written by the sampler. Re-encoding
// rejects duplicate, unknown and missing fields, including unexpected nulls.
func ReadRelay(path string) (*proto.RelayStatus, error) {
	data, err := files.ReadForeign(path, 1024)
	if err != nil {
		return nil, err
	}
	var v proto.RelayStatus
	bad := errors.New("невалидни показатели на сървъра за среща")
	if json.Unmarshal(data, &v) != nil || !v.Valid(time.Now()) {
		return nil, bad
	}
	encoded, _ := json.Marshal(v)
	if !bytes.Equal(bytes.TrimSpace(data), encoded) {
		return nil, bad
	}
	return &v, nil
}

type RelayConnection struct {
	Port   uint16
	Remote netip.AddrPort
}

// /proc/net/tcp covers the entire network namespace. Only count established
// sockets held by this process. No process arguments or environment are read.
func socketInodes(dir string) (map[string]bool, bool) {
	sockets := map[string]bool{}
	f, err := os.Open(dir)
	if err != nil {
		return sockets, false
	}
	defer f.Close()
	complete := true
	for {
		names, err := f.Readdirnames(512)
		for _, name := range names {
			link, e := os.Readlink(filepath.Join(dir, name))
			if e != nil && !errors.Is(e, os.ErrNotExist) {
				complete = false
			}
			if inode, ok := strings.CutPrefix(link, "socket:["); ok {
				sockets[strings.TrimSuffix(inode, "]")] = true
			}
		}
		if err != nil {
			return sockets, complete && errors.Is(err, io.EOF)
		}
	}
}

// The second result is false when counters are lower bounds.
func RelayConnections(pid int) ([]RelayConnection, bool) {
	sockets, complete := socketInodes(filepath.Join("/proc", strconv.Itoa(pid), "fd"))
	var out []RelayConnection
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		table, err := os.Open(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				complete = false
			}
			continue
		}
		scanner := bufio.NewScanner(table)
		batch := relaySockets(scanner, sockets)
		if scanner.Err() != nil || len(batch) == maxRelaySockets {
			complete = false
		}
		out = append(out, batch...)
		table.Close()
	}
	return out, complete
}

const maxRelaySockets = 8192

func relaySockets(scanner *bufio.Scanner, sockets map[string]bool) []RelayConnection {
	var out []RelayConnection
	for len(out) < maxRelaySockets && scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[3] != "01" || !sockets[fields[9]] {
			continue
		}
		_, lp, _ := strings.Cut(fields[1], ":")
		remote, rp, _ := strings.Cut(fields[2], ":")
		addr, err := hex.DecodeString(remote)
		if err != nil || len(addr) != 4 && len(addr) != 16 {
			continue
		}
		// Each 32-bit word is printed in native byte order.
		for i := 0; i < len(addr); i += 4 {
			binary.NativeEndian.PutUint32(addr[i:], binary.BigEndian.Uint32(addr[i:]))
		}
		ip, _ := netip.AddrFromSlice(addr)
		local, e1 := strconv.ParseUint(lp, 16, 16)
		port, e2 := strconv.ParseUint(rp, 16, 16)
		if e1 == nil && e2 == nil {
			out = append(out, RelayConnection{uint16(local), netip.AddrPortFrom(ip.Unmap(), uint16(port))})
		}
	}
	return out
}
