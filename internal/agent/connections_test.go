package agent

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestConnectionsNeedTheMachinesPermission(t *testing.T) {
	oldPause := watchPause
	watchPause = 100 * time.Millisecond
	t.Cleanup(func() { watchPause = oldPause })
	for _, allowed := range []bool{false, true} {
		s, addr := setup(t)
		serve(t, s, addr)
		a := enroll(t, s, "pc1")
		a.Connections = allowed
		m, err := s.Find("pc1")
		if err != nil {
			t.Fatal(err)
		}
		start(t, a)
		seq, err := s.AddOrder("pc1", proto.ActionConnections, 0, "", time.Minute, key(t, s, "operator"))
		if err != nil {
			t.Fatal(err)
		}
		if allowed {
			eventually(t, "a sample", func() bool { _, ok := s.Processes(m.ID, seq); return ok })
			if err := s.StopProcesses(m.ID, seq); err != nil {
				t.Fatal(err)
			}
		}
		want := proto.StatusOK
		if !allowed {
			want = proto.StatusRejected
		}
		eventually(t, "the result", func() bool { r, err := s.Result(m.ID, seq); return err == nil && r.Status == want })
		if _, ok := s.Processes(m.ID, seq); ok {
			t.Fatal("a sample stayed or was sent without permission")
		}
	}
}

func TestNameListeners(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := l.Addr().(*net.TCPAddr).AddrPort()
	var names listenerNames
	all, _, err := names.sockets.Read(monitor.TCPListeners)
	if err != nil {
		t.Skip("no socket tables here:", err)
	}
	want := ""
	for _, s := range all {
		if s.Listen && s.Local == at {
			want = s.Service
		}
	}
	list := []proto.Listener{{Proto: "tcp", Addr: at.Addr().String(), Port: int(at.Port())}, {Proto: "tcp", Addr: netip.IPv6Unspecified().String(), Port: 1}}
	names.set(list)
	if list[0].Service != want || list[1].Service != "" {
		t.Fatalf("%+v, want %q", list, want)
	}
}

// A new hub must compute the same hash as an agent that does not know services.
func TestInventoryHashOfAnOlderAgent(t *testing.T) {
	i := proto.Inventory{V: 1, Network: proto.NetworkInfo{Listeners: []proto.Listener{{Proto: "tcp", Addr: "::", Port: 22, User: "root"}}}}
	const old = "47f7295540194a6a4f62be8405eefc541955e7feea1d8820fc936ac4fcfa4dc2"
	if got := i.Hash(); got != old {
		t.Fatal(got)
	}
}
