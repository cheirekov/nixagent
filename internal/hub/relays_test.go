package hub

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/monitor"
)

func TestRelayRegistry(t *testing.T) {
	s := open(t, Store{Dir: t.TempDir()})
	old := []string{"tcp://ONE.example:1", "wss://one.example:2", "tcp://two.example:3"}
	n, err := s.SetNetwork(old)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.Relays()
	if err != nil || len(list) != 2 || list[0].Name != "" || len(list[0].Addresses) != 2 {
		t.Fatal(list, err)
	}
	if err = s.AddRelay("one", old[:2], "София"); err != nil {
		t.Fatal(err)
	}
	if err = s.AddRelay("one", old[2:], ""); err == nil {
		t.Fatal("duplicate name")
	}
	if err = s.AddRelay("three", old[:1], ""); err == nil {
		t.Fatal("duplicate address")
	}
	if err = s.AddRelay("three", []string{"tcp://a:b@host:33"}, ""); err == nil {
		t.Fatal("user info")
	}
	if err = s.AddRelay("two", old[2:], ""); err != nil {
		t.Fatal(err)
	}
	if err = s.RemoveRelay("two", false); err != nil {
		t.Fatal(err)
	}
	if err = s.RemoveRelay("one", false); err == nil {
		t.Fatal("last relay removed")
	}
	updated, err := s.Network()
	if err != nil || updated.Name != n.Name || len(updated.Peers) != 2 {
		t.Fatal(err)
	}
	list, err = s.Relays()
	if err != nil || len(list) != 1 || list[0].Name != "one" || list[0].Note != "София" || list[0].Added.IsZero() {
		t.Fatal(list, err)
	}
	if err = s.RemoveRelay("one", true); err != nil {
		t.Fatal(err)
	}
	if list, err = s.Relays(); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
}

func TestRelayConcurrentAdd(t *testing.T) {
	s := open(t, Store{Dir: t.TempDir()})
	results := make(chan error, 2)
	for _, name := range []string{"a", "b"} {
		go func() { results <- s.AddRelay(name, []string{"tcp://" + name + ":1"}, "") }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Relays()
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	if _, err = s.SetNetwork([]string{"tcp://c:1"}); err != nil {
		t.Fatal(err)
	}
	list, err = s.Relays()
	if err != nil || len(list) != 1 || list[0].Name != "" {
		t.Fatal(list, err)
	}
}

func TestRelayProbes(t *testing.T) {
	s := open(t, Store{Dir: t.TempDir()})
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	addr := server.Listener.Addr().String()
	tcp, wss := "tcp://"+addr, "wss://"+addr
	if err := s.AddRelay("server", []string{tcp, wss}, ""); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	active := map[netip.AddrPort]bool{}
	connections, _ := monitor.RelayConnections(os.Getpid())
	for _, c := range connections {
		active[c.Remote] = true
	}
	if !probeRelay(context.Background(), tcp, RelayStatus{}, active).Connected {
		t.Fatal("missing process connection")
	}
	if err = s.checkRelays(context.Background()); err != nil {
		t.Fatal(err)
	}
	list, err := s.Relays()
	if err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	for _, a := range []string{tcp, wss} {
		v := list[0].Status[a]
		if v.Connected || v.LastError != "" || v.Checked.IsZero() || v.LatencyMS <= 0 || v.LastSuccess != v.Checked {
			t.Fatal(a, v)
		}
	}
	conn.Close()
	server.Close()
	prev := list[0].Status[wss]
	fail := probeRelay(context.Background(), wss, prev, nil)
	if fail.LastError == "" || fail.LastSuccess != prev.LastSuccess || fail.Connected || !fail.Since.After(prev.Since) {
		t.Fatal(fail)
	}
	again := probeRelay(context.Background(), wss, fail, nil)
	if again.Since != fail.Since {
		t.Fatal(again)
	}
}

func TestRelayTLSRequired(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
	}()
	addr := l.Addr().String()
	prev := RelayStatus{LastSuccess: time.Now().UTC()}
	v := probeRelay(context.Background(), "wss://"+addr, prev, map[netip.AddrPort]bool{})
	<-done
	if !strings.Contains(v.LastError, "TLS") || v.LastSuccess != prev.LastSuccess {
		t.Fatal(v)
	}
}

func TestRelayRotationGuard(t *testing.T) {
	for _, signed := range []bool{false, true} {
		s, keys := newStore(t)
		a, b := "tcp://first.example:1", "tcp://second.example:1"
		if err := s.AddRelayForMachine("first", []string{a}, "", ""); err != nil {
			t.Fatal(err)
		}
		if signed {
			if _, _, err := s.SignNotice(keys, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.AddRelayForMachine("second", []string{b}, "", ""); err != nil {
			t.Fatal(err)
		}
		if err := s.RemoveRelay("first", false); err == nil || !strings.Contains(err.Error(), "--force") || !strings.Contains(err.Error(), "notice") {
			t.Fatalf("signed=%v: %v", signed, err)
		}
		n, err := s.Network()
		if err != nil || len(n.Peers) != 2 {
			t.Fatal("failed removal changed peers", err)
		}
		if _, _, err := s.SignNotice(keys, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.RemoveRelay("first", false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStaleRelayStatus(t *testing.T) {
	s := open(t, Store{Dir: t.TempDir()})
	a := "tcp://meet.example:1"
	if err := s.AddRelayForMachine("meet", []string{a}, "", ""); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).UTC()
	if err := files.WriteJSON(s.path("relay-status.json"), map[string]RelayStatus{a: {Checked: old, LastSuccess: old, Connected: true}}); err != nil {
		t.Fatal(err)
	}
	list, err := s.Relays()
	if err != nil {
		t.Fatal(err)
	}
	v := list[0].Status[a]
	if !v.Stale || v.Connected || !v.Checked.Equal(old) {
		t.Fatalf("stale probe: %+v", v)
	}
}

func TestRelayGuardUsesLatestNotice(t *testing.T) {
	s, keys := newStore(t)
	for _, name := range []string{"old", "known"} {
		if err := s.AddRelayForMachine(name, []string{"tcp://" + name + ".example:1"}, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.SignNotice(keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveRelay("old", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignNotice(keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.AddRelayForMachine("next", []string{"tcp://next.example:1"}, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveRelay("known", false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("last signed address removed: %v", err)
	}
	if err := s.RemoveRelay("known", true); err != nil {
		t.Fatal(err)
	}
}

func TestConnectedRelayIsProbedRarely(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address, at := "tcp://"+l.Addr().String(), netip.MustParseAddrPort(l.Addr().String())
	connected := map[netip.AddrPort]bool{at: true}
	first := probeRelay(context.Background(), address, RelayStatus{}, connected)
	if first.LastError != "" || first.LatencyMS == 0 {
		t.Fatalf("%+v", first)
	}
	l.Close()
	if v := probeRelay(context.Background(), address, first, connected); v.LastError != "" || !v.Measured.Equal(first.Measured) || v.Checked.Before(first.Checked) {
		t.Fatalf("излишна проба: %+v", v)
	}
	if v := probeRelay(context.Background(), address, first, nil); v.LastError == "" {
		t.Fatal("загубената връзка не води до нова проба")
	}
	first.Measured = first.Measured.Add(-2 * time.Hour)
	if v := probeRelay(context.Background(), address, first, connected); v.LastError == "" {
		t.Fatal("няма проба след час")
	}
}
