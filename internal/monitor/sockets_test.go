package monitor

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestUnitName(t *testing.T) {
	for path, want := range map[string]string{
		"/system.slice/nginx.service": "nginx.service",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/opencodex.service":                    "opencodex.service",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.chromium.Chromium-5897.scope": "app-org.chromium.Chromium.scope",
		"/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope":  "docker-0123456789ab",
		"/system.slice/system-postgresql.slice/postgresql@17-main.service/worker":                      "postgresql@17-main.service",
		"/init.scope": "init.scope",
		"/":           "",
	} {
		if got := unitName(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// The kernel of the test machine answers, so the offsets are checked for real.
func TestSocketsOfThisProcess(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	far, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	if _, err := c.Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(far, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	var s Sockets
	all, _, err := s.Read(TCPAll)
	if err != nil {
		t.Skip("no socket tables here:", err)
	}
	at, from := l.Addr().(*net.TCPAddr).AddrPort(), c.LocalAddr().(*net.TCPAddr).AddrPort()
	listens, received := false, false
	for _, v := range all {
		listens = listens || v.Listen && v.Local == at
		received = received || !v.Listen && v.Local == at && v.Remote == from && v.Rx == 5000
	}
	if !listens || !received {
		t.Fatal(listens, received)
	}
}

func TestParseDiagIgnoresDamage(t *testing.T) {
	b := make([]byte, diagBody+6)
	b[0], b[diagBody] = 2, 200
	if _, _, ok := parseDiag(b); !ok {
		t.Fatal("a damaged attribute hid the socket")
	}
	if _, _, ok := parseDiag(b[:40]); ok {
		t.Fatal("a short message was accepted")
	}
}

func TestGroup(t *testing.T) {
	at := netip.MustParseAddrPort
	open := func(cookie uint64, local, remote, service string, rx, tx uint64) Socket {
		return Socket{Cookie: cookie, Local: at(local), Remote: at(remote), Service: service, Rx: rx, Tx: tx}
	}
	all := []Socket{
		{Listen: true, Local: at("0.0.0.0:443"), Service: "nginx.service"},
		open(1, "192.0.2.1:443", "198.51.100.7:5000", "nginx.service", 100, 2000),
		open(2, "192.0.2.1:443", "198.51.100.7:5001", "nginx.service", 100, 3000),
		open(3, "192.0.2.1:40000", "203.0.113.9:443", "nix-daemon.service", 90000, 10),
		// The same port number as a listener on another address does not make it incoming.
		{Listen: true, Local: at("127.0.0.1:40000"), Service: "local.service"},
		open(4, "127.0.0.1:40001", "127.0.0.1:443", "", 1, 1),
		open(5, "192.0.2.1:40002", "192.0.2.1:443", "", 1, 1),
	}
	before := map[uint64]Socket{1: open(1, "192.0.2.1:443", "198.51.100.7:5000", "", 100, 1000), 3: all[3]}
	got, total := group(all, before, map[string]string{"0": "root"}, 2)
	want := []proto.Connection{
		{In: true, Remote: "198.51.100.7", Port: 443, Service: "nginx.service", User: "root", Count: 2, Rx: 200, Tx: 5000, RxRate: 50, TxRate: 2000},
		{Remote: "203.0.113.9", Port: 443, Service: "nix-daemon.service", User: "root", Count: 1, Rx: 90000, Tx: 10},
	}
	if total != 3 || len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("%d %+v", total, got)
	}
}

func TestSpeedNeedsACompleteEarlierReading(t *testing.T) {
	c := Connections{last: time.Now().Add(-time.Second)}
	s, err := c.Sample()
	if err != nil {
		t.Skip("no socket tables here:", err)
	}
	for _, v := range s.Connections {
		if v.RxRate != 0 || v.TxRate != 0 {
			t.Fatalf("%+v", v)
		}
	}
	if c.open == nil {
		t.Fatal("a complete reading was not kept")
	}
}

func TestParseCounters(t *testing.T) {
	got := parseCounters("Inter-| Receive\n face |bytes\n    lo: 5 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n  eth0:123 1 0 0 0 0 0 0 456 1 0 0 0 0 0 0\n")
	if len(got) != 1 || got[0].Name != "eth0" || got[0].Rx != 123 || got[0].Tx != 456 {
		t.Fatalf("%+v", got)
	}
}
