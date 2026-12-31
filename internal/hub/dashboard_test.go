package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestDashboardMissingMeasurements(t *testing.T) {
	dir := t.TempDir()
	s := open(t, Store{Dir: filepath.Join(dir, "hub")})
	keys := filepath.Join(dir, "keys")
	if err := s.Init([]string{"localhost:7443"}, keys); err != nil {
		t.Fatal(err)
	}
	_, m, err := s.Invite("pc1", "test", keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update("pc1", func(m *Machine) error { m.Key = []byte("test"); return nil }); err != nil {
		t.Fatal(err)
	}
	server, err := (&Server{Store: s.Store}).dashboard("127.0.0.1:7480")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(s.path("dashboard.secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []bool{true, false} {
		r := proto.Report{MonitorUnavailable: missing}
		if !missing {
			r.Measurements = proto.Measurements{MemTotal: 100, MemAvailable: 55, CPUs: 2, FailedUnits: []string{}}
		}
		if err := s.SaveStatus(m.ID, Status{Seen: time.Now(), Report: r}, false); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7480/", nil)
		req.AddCookie(&http.Cookie{Name: "nixagent7480", Value: string(secret)})
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, req)
		page := w.Body.String()
		if w.Code != 200 || !strings.Contains(page, "на линия") || !strings.Contains(page, "</html>") || strings.Contains(page, "мониторът") != missing || strings.Contains(page, "<meter") == missing || strings.Contains(page, "Работи от") == missing {
			t.Fatalf("missing=%v status=%d invalid dashboard", missing, w.Code)
		}
	}
}

func TestDashboardPages(t *testing.T) {
	s, keys := newStore(t)
	if _, err := s.SetNetwork([]string{"tcp://192.0.2.10:44556", "wss://192.0.2.10:44557"}); err != nil {
		t.Fatal(err)
	}
	one, two := invite(t, s, keys, "acme/office"), invite(t, s, keys, "globex/office")
	if err := s.AddRelayForMachine("sofia", []string{"tcp://192.0.2.10:44556", "wss://192.0.2.10:44557"}, "", two.Ref()); err != nil {
		t.Fatal(err)
	}
	rx := uint64(5 << 30)
	for i, m := range []Machine{one, two} {
		if _, err := s.Update(m.ID, func(m *Machine) error { m.Key = []byte{byte(i)}; return nil }); err != nil {
			t.Fatal(err)
		}
		r := proto.Report{Hostname: "office", Measurements: proto.Measurements{MemTotal: 100, MemAvailable: 55, CPUs: 2, FailedUnits: []string{}, Disks: []proto.Disk{{Mount: "/", Total: 9, Free: 5}}}}
		r.Relay = &proto.RelayStatus{V: 1, Started: time.Now().Unix() - 60, Checked: time.Now().Unix(), TCP: 3, RxBytes: &rx}
		if i == 0 {
			r.Relay.TCP = 77
		}
		if err := s.SaveStatus(m.ID, Status{Seen: time.Now(), Report: r}, true); err != nil {
			t.Fatal(err)
		}
	}
	for m, inv := range map[string]proto.Inventory{
		one.ID: {Network: proto.NetworkInfo{Meeting: []string{"tcp://192.0.2.10:44556"},
			Interfaces: []proto.Interface{{Name: "enp1s0", Kind: "ethernet", Up: true, Addrs: []string{"192.168.1.5/24"}}},
			VPNs:       []proto.VPN{{Name: "<script>", Kind: "wireguard", Active: true}}},
			Packages: []proto.Package{{Name: "openssl", Version: "3.6.1"}}},
		two.ID: {Network: proto.NetworkInfo{Interfaces: []proto.Interface{{Name: "eth0", Kind: "ethernet", Up: true, Addrs: []string{"192.0.2.111/24"}}}}},
	} {
		if err := files.WriteJSON(s.machine(m, "inventory.json"), InventoryView{Seen: time.Now(), Inventory: inv}); err != nil {
			t.Fatal(err)
		}
	}
	token, _, err := s.NewJoinCode("acme", "test", keys, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := proto.ParseJoinCode(token)
	j, err := s.Join(proto.JoinRequest{Code: code.Code, Secret: code.Secret, Hostname: "new"}, make([]byte, 32), "192.0.2.9")
	if err != nil {
		t.Fatal(err)
	}
	server, err := (&Server{Store: s.Store}).dashboard("127.0.0.1:7480")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := os.ReadFile(s.path("dashboard.secret"))
	get := func(path, host, cookie string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
		req.AddCookie(&http.Cookie{Name: "nixagent7480", Value: cookie})
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	for path, want := range map[string][]string{
		"/":                  {"acme", "globex", one.Short(), two.Short(), "192.168.1.5 (enp1s0)", "Чакащи (1)", "<dt>VPN</dt><dd>wireguard</dd>"},
		"/?q=openssl":        {"acme/office", "пакет openssl 3.6.1"},
		"/?q=192.168.1.5":    {"адрес 192.168.1.5/24"},
		"/machine/" + one.ID: {one.ID, "<dd>sofia</dd>", "openssl", "&lt;script&gt;", "polyline", "192.168.1.5/24"},
		"/relays":            {"sofia", "acme/office", "globex/office", "5.0 GiB получени", "3 TCP", "няма данни за изпратени"},
		"/pending":           {j.Check, "192.0.2.9", "nixagentctl approve"},
	} {
		status, body := get(path, "127.0.0.1:7480", string(secret))
		if status != 200 || strings.Contains(body, "<script>") || strings.Contains(body, code.Secret) || path == "/relays" && strings.Contains(body, "77 TCP") {
			t.Errorf("%s: %d", path, status)
		}
		for _, text := range want {
			if !strings.Contains(body, text) {
				t.Errorf("%s няма %q", path, text)
			}
		}
		if status, _ := get(path, "127.0.0.1:7480", "x"); status != http.StatusForbidden {
			t.Errorf("%s се отваря без вход", path)
		}
		if status, _ := get(path, "evil.example.com", string(secret)); status != http.StatusForbidden {
			t.Errorf("%s се отваря през чуждо име", path)
		}
	}
	if status, _ := get("/machine/nothing", "127.0.0.1:7480", string(secret)); status != http.StatusNotFound {
		t.Errorf("липсваща машина: %d", status)
	}
}

func TestSearchPerMachine(t *testing.T) {
	st, keys := newStore(t)
	a, b := invite(t, st, keys, "alpha"), invite(t, st, keys, "bravo")
	for _, m := range []Machine{a, b} {
		v := InventoryView{}
		for j := 0; j < maxHits+1; j++ {
			v.Inventory.Packages = append(v.Inventory.Packages, proto.Package{Name: fmt.Sprintf("package-%d", j)})
		}
		if err := files.WriteJSON(st.machine(m.ID, "inventory.json"), v); err != nil {
			t.Fatal(err)
		}
	}
	cards := []card{{View: View{Machine: a}}, {View: View{Machine: b}}}
	hits := st.search(cards, "PACKAGE")
	if len(hits) != 2*(maxHits+1) || hits[maxHits+1].Machine.ID != b.ID || !strings.Contains(hits[maxHits].What, "първите") || !strings.Contains(hits[len(hits)-1].What, "първите") {
		t.Fatalf("truncation lost a machine or warning, %d rows", len(hits))
	}
}

func TestLargeHistoryAndZeroMemory(t *testing.T) {
	st, keys := newStore(t)
	m := invite(t, st, keys, "memory")
	now := time.Now().UTC()
	old := sample{Time: now.Add(-time.Minute), MemAvailable: 10 << 30, Disks: []proto.Disk{{Mount: strings.Repeat("x", 70000)}}}
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := files.Write(st.machine(m.ID, "history.jsonl"), append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveStatus(m.ID, Status{Seen: now}, true); err != nil {
		t.Fatal(err)
	}
	from := now.Add(-time.Hour)
	history := st.history(m.ID, from)
	if len(history) != 2 {
		t.Fatalf("history length %d", len(history))
	}
	series := charts(history, from, now)
	if len(series) < 2 || series[1].Now != Bytes(0) || series[1].High != Bytes(10<<30) {
		t.Fatalf("memory chart: %+v", series)
	}
}

func TestRelayTrafficRequiresAssignedID(t *testing.T) {
	m := Machine{ID: "pretender"}
	traffic := &proto.RelayStatus{TCP: 42}
	v := View{Machine: m, Online: true}
	v.Status.Report.Relay = traffic
	cards := []card{{View: v}}
	r := Relay{Addresses: []string{"tcp://192.0.2.2:1"}}
	for _, id := range []string{"", "other", m.ID} {
		r.MachineID = id
		got := relayCards([]Relay{r}, cards)[0]
		if (got.Traffic == traffic) != (id == m.ID) {
			t.Fatalf("wrong traffic attribution for %q", id)
		}
	}
}

func TestInventorySummaryRefresh(t *testing.T) {
	st, keys := newStore(t)
	m := invite(t, st, keys, "pc")
	srv := Server{Store: st.Store}
	for _, host := range []string{"first", "other"} {
		inv := proto.Inventory{V: proto.Version, Network: proto.NetworkInfo{Meeting: []string{host}}}
		hash := inv.Hash()
		if err := files.WriteJSON(st.machine(m.ID, "inventory.json"), InventoryView{Hash: hash, Inventory: inv}); err != nil {
			t.Fatal(err)
		}
		if srv.wantInventory(m.ID, hash) {
			t.Fatal("unchanged hash requested")
		}
		summary := srv.inventorySummary(m.ID)
		if len(summary.Meeting) != 1 || summary.Meeting[0] != host {
			t.Fatalf("stale summary: %v", summary)
		}
	}
	srv.wantInventory(m.ID, proto.InventoryDisabled)
	if len(srv.inventorySummary(m.ID).Meeting) != 0 {
		t.Fatal("disabled data visible")
	}
}
