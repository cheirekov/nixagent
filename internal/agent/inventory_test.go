package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestInventoryParsers(t *testing.T) {
	services, vpns := parseServices("Id=job.service\nType=oneshot\n\nId=tailscaled.service\nActiveState=inactive\nType=notify\nNRestarts=3\n\nId=wg-quick@office.service\nType=oneshot\nActiveState=active\n")
	if len(services) != 1 || services[0].Restarts != 3 || len(vpns) != 2 || vpns[0].Active || !vpns[1].Active {
		t.Fatal(services, vpns)
	}
	prefix := "/nix/store/" + strings.Repeat("a", 32) + "-"
	pkgs := parsePackages(prefix + "foo-bar-2.0-bin\n" + prefix + "a-tool\n" + prefix + "foo-bar-2.0-bin\n")
	if len(pkgs) != 2 || pkgs[0].Version != "" || pkgs[1].Name != "foo-bar" || pkgs[1].Version != "2.0-bin" {
		t.Fatal(pkgs)
	}
	if parsePackages("garbage") != nil {
		t.Fatal("bad references")
	}
	if !slices.Equal(parseDNS("# resolver\nnameserver 192.0.2.1 # local\nnameserver ::1\nsearch foo"), []string{"192.0.2.1", "::1"}) {
		t.Fatal("dns")
	}
	routes := parseRoutes("Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 010200C0 0003 0 0 100 00000000", false)
	if len(routes) != 1 || routes[0].Gateway != "192.0.2.1" || routes[0].Dest != "0.0.0.0/0" || routes[0].Metric != 100 {
		t.Fatal(routes)
	}
	v6 := parseRoutes("20010db8000000000000000000000000 40 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000010 0 0 00000003 eth0", true)
	if len(v6) != 1 || v6[0].Dest != "2001:db8::/64" || v6[0].Gateway != "fe80::1" || v6[0].Metric != 16 {
		t.Fatal(v6)
	}
	established := map[netip.AddrPort]bool{}
	sockets := parseSockets("0: 0100007F:01BB 00000000:0000 0A 0 0 0 1000\n1: 0100007F:FF00 010200C0:01BB 01 0 0 0 1000\n2: 0100007F:FF02 020200C0:01BB 06 0 0 0 1000", "tcp", established)
	if len(sockets) != 1 || sockets[0].Port != 443 || sockets[0].Addr != "127.0.0.1" {
		t.Fatal(sockets)
	}
	udp := parseSockets("0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 0 0 0 0", "udp6", established)
	if len(udp) != 1 || udp[0].Addr != "::1" || udp[0].Port != 53 {
		t.Fatal(udp)
	}
	peers, ok := meeting(context.Background(), []string{"tcp://192.0.2.1:443", "tcp://192.0.2.2:443", "udp://192.0.2.1:443"}, established)
	if !ok || !slices.Equal(peers, []string{"tcp://192.0.2.1:443"}) {
		t.Fatal(peers)
	}
}

func TestInventoryTransport(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	c, err := a.client(a.path("agent.key"), a.state.Trust, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	ctx := context.Background()
	i := proto.Inventory{V: proto.Version, Packages: []proto.Package{{Name: "foo", Version: "1"}}}
	poll := func(hash string, wait int, want bool) {
		t.Helper()
		var res proto.PollResponse
		req := proto.PollRequest{V: proto.Version, TrustSeq: a.state.Trust.Seq, Wait: wait, InventoryHash: hash}
		if err := post(ctx, c, addr, "/v1/poll", req, &res); err != nil || res.WantInventory != want {
			t.Fatalf("want=%t err=%v", res.WantInventory, err)
		}
	}
	poll("", 0, false)
	poll(i.Hash(), 30, true)
	req := proto.InventoryRequest{V: proto.Version, Inventory: i, Hash: "wrong"}
	send := func(wantError bool) {
		t.Helper()
		err := post(ctx, c, addr, "/v1/inventory", req, &struct{}{})
		if (err != nil) != wantError {
			t.Fatalf("upload error=%v", err)
		}
	}
	send(true)
	req.Hash = i.Hash()
	a.sendInventory(ctx, c, addr, req)
	if err := <-a.inventory.uploading; err != nil {
		t.Fatal(err)
	}
	poll(i.Hash(), 0, false)
	poll("", 0, false)
	v, err := s.Inventory(a.state.Machine)
	if err != nil || v.Seen.IsZero() || v.Hash != i.Hash() {
		t.Fatal("missing snapshot", err)
	}
	i.Packages[0].Version = "2"
	poll(i.Hash(), 30, true)
	req.Hash = i.Hash()
	send(false)
	poll(i.Hash(), 0, false)
	oversized := struct {
		proto.InventoryRequest
		Padding string
	}{req, strings.Repeat("x", 1<<20)}
	if err := post(ctx, c, addr, "/v1/inventory", oversized, &struct{}{}); err == nil {
		t.Fatal("oversized request accepted")
	}
	poll(proto.InventoryDisabled, 0, false)
	// An upload from the previous process may arrive after disabling inventory.
	send(true)
	if _, err := s.Inventory(a.state.Machine); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("inventory not removed", err)
	}
}

func TestInventoryCompatibility(t *testing.T) {
	var a Agent
	snapshot := a.prepareInventory(context.Background(), "")
	if snapshot.Hash != proto.InventoryDisabled || a.inventory.collecting != nil {
		t.Fatal("disabled agent collected inventory")
	}
	var old proto.PollResponse
	if err := json.Unmarshal([]byte(`{"v":1,"tasks":[]}`), &old); err != nil || old.WantInventory {
		t.Fatal("old hub")
	}
	a.Inventory = true
	a.inventory.collecting = make(chan proto.InventoryRequest, 1)
	a.inventory.uploading = make(chan error, 1)
	a.inventory.uploading <- errors.New("write failure")
	if a.prepareInventory(context.Background(), "").Hash != "" || time.Until(a.inventory.retry) <= 0 {
		t.Fatal("missing backoff")
	}
}
