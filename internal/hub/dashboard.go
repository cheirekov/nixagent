package hub

import (
	"bufio"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

//go:embed dashboard.html
var page string

type View struct {
	Machine Machine
	Status  Status
	Online  bool
	Alarms  []string
	Last    *proto.Result
	// Expected is the system the machine last confirmed, empty before that.
	Expected string
	// Applied lists the releases the machine has confirmed, oldest first.
	Applied []uint64
}

func (s Store) view(m Machine, trust uint64, now time.Time) (View, error) {
	st, err := s.Status(m.ID)
	if err != nil {
		return View{}, err
	}
	v := View{Machine: m, Status: st, Online: Online(st, now), Last: s.Last(m.ID), Applied: s.Applied(m.ID)}
	if v.Expected, err = s.Expected(m.ID); err != nil {
		return v, err
	}
	v.Alarms = Alarms(m, st, v.Last, v.Expected, trust, now)
	return v, nil
}

// Overview is the single source for the dashboard and the command line.
func (s Store) Overview(now time.Time) ([]View, error) {
	all, err := s.Machines()
	if err != nil {
		return nil, err
	}
	t, err := s.Trust()
	if err != nil {
		return nil, err
	}
	out := []View{}
	for _, m := range all {
		v, err := s.view(m, t.Trust.Seq, now)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// card adds what the list shows from the inventory.
type card struct {
	View
	inventorySummary
}

// The lists need just the rendered addresses and VPN kinds, and the reported
// meeting endpoints. Keep neither the full interfaces nor the other tables.
type inventorySummary struct {
	Addresses []string
	VPNs      []string
	Meeting   []string
}

// vpnKinds sums up the kinds, because one VPN has both a service and an interface.
func vpnKinds(n proto.NetworkInfo) []string {
	on, off := []string{}, []string{}
	for _, v := range n.VPNs {
		if v.Active && !slices.Contains(on, v.Kind) {
			on = append(on, v.Kind)
		}
	}
	for _, v := range n.VPNs {
		if name := v.Kind + " (спрян)"; !slices.Contains(on, v.Kind) && !slices.Contains(off, name) {
			off = append(off, name)
		}
	}
	return append(on, off...)
}

// listAddresses are those people know a machine by, without containers and tunnels.
func listAddresses(n proto.NetworkInfo) []string {
	out := []string{}
	for _, i := range n.Interfaces {
		if !i.Up || i.Kind == "virtual" || i.Kind == "bridge" {
			continue
		}
		for _, a := range i.Addrs {
			if ip, _, err := net.ParseCIDR(a); err == nil && ip.To4() != nil && !ip.IsLinkLocalUnicast() && len(out) < 4 {
				out = append(out, ip.String()+" ("+i.Name+")")
			}
		}
	}
	return out
}

type group struct {
	Tenant string
	Cards  []card
	Online int
	Alarms int
}

func grouped(cards []card) []group {
	out := []group{}
	for _, c := range cards {
		i := slices.IndexFunc(out, func(g group) bool { return g.Tenant == c.Machine.Tenant })
		if i < 0 {
			i, out = len(out), append(out, group{Tenant: c.Machine.Tenant})
		}
		g := &out[i]
		g.Cards = append(g.Cards, c)
		if c.Online {
			g.Online++
		}
		if len(c.Alarms) > 0 {
			g.Alarms++
		}
	}
	return out
}

type hit struct {
	Machine Machine
	What    string
}

const maxHits = 25 // per machine

// search answers questions such as which machines have openssl or 192.168.1.5.
func (s Store) search(cards []card, q string) []hit {
	out := []hit{}
	q = strings.ToLower(q)
	for _, c := range cards {
		start := len(out)
		cut := false
		add := func(what string, fields ...string) {
			if !cut && strings.Contains(strings.ToLower(strings.Join(fields, " ")), q) {
				if len(out)-start == maxHits {
					out = append(out, hit{c.Machine, fmt.Sprintf("Показани са първите %d съвпадения за тази машина. Уточнете търсенето.", maxHits)})
					cut = true
					return
				}
				out = append(out, hit{c.Machine, what})
			}
		}
		add("машина, hostname "+c.Status.Report.Hostname, c.Machine.Ref(), c.Machine.ID, c.Status.Report.Hostname)
		stored, err := s.Inventory(c.Machine.ID)
		if err != nil {
			continue
		}
		inv := stored.Inventory
		for _, i := range inv.Network.Interfaces {
			for _, a := range append([]string{i.MAC}, i.Addrs...) {
				add("адрес "+a+" на "+i.Name, a)
			}
		}
		for _, v := range inv.Network.VPNs {
			add("VPN "+v.Kind+" "+v.Name, v.Kind, v.Name)
		}
		for _, l := range inv.Network.Listeners {
			add(fmt.Sprintf("порт %d %s, %s", l.Port, l.Proto, l.Service), fmt.Sprintf("порт %d", l.Port), l.Service)
		}
		for _, v := range inv.Services {
			add("услуга "+v.Name+", "+v.Active, v.Name, v.Description)
		}
		for _, p := range inv.Packages {
			add("пакет "+p.Name+" "+p.Version, p.Name+" "+p.Version)
		}
	}
	return out
}

type sample struct {
	Time         time.Time      `json:"time"`
	Load1        float64        `json:"load1"`
	MemAvailable uint64         `json:"mem_available"`
	TempC        float64        `json:"temp_c"`
	Disks        []proto.Disk   `json:"disks"`
	Uptime       uint64         `json:"uptime"`
	Traffic      *proto.Traffic `json:"traffic"`
	// Speeds in bytes per second since the previous sample.
	rx, tx   float64
	measured bool
}

func (s Store) history(id string, since time.Time) []sample {
	out := []sample{}
	for _, name := range []string{"history.jsonl.1", "history.jsonl"} {
		f, err := os.Open(s.machine(id, name))
		if err != nil {
			continue
		}
		lines := bufio.NewScanner(f)
		lines.Buffer(nil, historyLimit+1)
		for lines.Scan() {
			var v sample
			// A line cut by a power failure is skipped.
			if json.Unmarshal(lines.Bytes(), &v) == nil && v.Time.After(since) {
				out = append(out, v)
			}
		}
		if err := lines.Err(); err != nil {
			log.Printf("%s: историята не може да се прочете: %v", id, err)
		}
		f.Close()
	}
	return out
}

type chart struct {
	Title, Now, Low, High string
	// Lines are separate where there were no reports, so a gap stays visible.
	Lines []string
}

const chartWidth, chartHeight = 600.0, 80.0

func draw(title string, samples []sample, from, to time.Time, format func(float64) string, value func(sample) (float64, bool)) *chart {
	type point struct {
		t time.Time
		v float64
	}
	points := []point{}
	// A sample without a value ends the line, otherwise it would hide a restart.
	broken, missing := map[int]bool{}, false
	for _, s := range samples {
		v, ok := value(s)
		if ok {
			broken[len(points)] = missing
			points = append(points, point{s.Time, v})
		}
		missing = !ok
	}
	if len(points) == 0 {
		return nil
	}
	low, high := points[0].v, points[0].v
	for _, p := range points {
		low, high = min(low, p.v), max(high, p.v)
	}
	c := &chart{Title: title, Now: format(points[len(points)-1].v), Low: format(low), High: format(high)}
	if missing {
		c.Now = "няма данни"
	}
	span := high - low
	if span == 0 {
		span = 1
	}
	var line strings.Builder
	for i, p := range points {
		if i > 0 && (broken[i] || p.t.Sub(points[i-1].t) > 15*time.Minute) {
			c.Lines = append(c.Lines, line.String())
			line.Reset()
		}
		x := p.t.Sub(from).Seconds() / to.Sub(from).Seconds() * chartWidth
		y := chartHeight - 4 - (p.v-low)/span*(chartHeight-8)
		// The repeated point makes a single sample visible as a dot.
		fmt.Fprintf(&line, "%.1f,%.1f %.1f,%.1f ", x, y, x+0.5, y)
	}
	c.Lines = append(c.Lines, line.String())
	return c
}

// speeds turns the counters into speeds. A restart, another set
// of network cards or a gap in the reports gives no speed, because the average would hide what happened.
func speeds(samples []sample) {
	for i := 1; i < len(samples); i++ {
		a, b := samples[i-1], &samples[i]
		seconds := b.Time.Sub(a.Time).Seconds()
		if a.Traffic == nil || b.Traffic == nil || b.Traffic.Rx < a.Traffic.Rx || b.Traffic.Tx < a.Traffic.Tx || seconds < 1 || seconds > 900 ||
			float64(b.Uptime) < seconds || !slices.Equal(a.Traffic.Cards, b.Traffic.Cards) {
			continue
		}
		b.rx, b.tx, b.measured = float64(b.Traffic.Rx-a.Traffic.Rx)/seconds, float64(b.Traffic.Tx-a.Traffic.Tx)/seconds, true
	}
}

func charts(samples []sample, from, to time.Time) []*chart {
	speeds(samples)
	speed := func(v float64) string { return Amount(uint64(v)) + "/s" }
	size := func(v float64) string { return Bytes(uint64(v)) }
	all := []*chart{
		draw("Товар", samples, from, to, func(v float64) string { return fmt.Sprintf("%.2f", v) }, func(s sample) (float64, bool) { return s.Load1, true }),
		draw("Свободна памет", samples, from, to, size, func(s sample) (float64, bool) { return float64(s.MemAvailable), true }),
		draw("Свободно на /", samples, from, to, size, func(s sample) (float64, bool) {
			for _, d := range s.Disks {
				if d.Mount == "/" {
					return float64(d.Free), true
				}
			}
			return 0, false
		}),
		draw("Получава от мрежата", samples, from, to, speed, func(s sample) (float64, bool) { return s.rx, s.measured }),
		draw("Изпраща в мрежата", samples, from, to, speed, func(s sample) (float64, bool) { return s.tx, s.measured }),
		draw("Температура", samples, from, to, func(v float64) string { return fmt.Sprintf("%.0f °C", v) }, func(s sample) (float64, bool) { return s.TempC, s.TempC > 0 }),
	}
	return slices.DeleteFunc(all, func(c *chart) bool { return c == nil })
}

func percent(part, whole uint64) int {
	if whole == 0 {
		return 0
	}
	return int(float64(part) / float64(whole) * 100)
}

var periods = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

func (s *Server) cards(now time.Time) ([]card, error) {
	views, err := s.Store.Overview(now)
	if err != nil {
		return nil, err
	}
	out := []card{}
	for _, v := range views {
		c := card{View: v, inventorySummary: s.inventorySummary(v.Machine.ID)}
		out = append(out, c)
	}
	return out, nil
}

func (s *Server) dashboard(listen string) (*http.Server, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("таблото работи само на локален адрес, например 127.0.0.1:7480")
	}
	secret, err := os.ReadFile(s.Store.path("dashboard.secret"))
	if errors.Is(err, os.ErrNotExist) {
		secret = []byte(proto.NewSecret())
		err = files.Write(s.Store.path("dashboard.secret"), secret)
	}
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New("page").Funcs(template.FuncMap{
		"bytes": Bytes, "short": Short,
		"used": func(free, total uint64) int { return 100 - percent(free, total) },
		"ago":  func(t time.Time) string { return Ago(time.Since(t)) },
		"up":   func(sec uint64) string { return Ago(time.Duration(sec) * time.Second) },
		"load": func(r proto.Report) string { return fmt.Sprintf("%.2f на %d ядра", r.Load1, r.CPUs) },
		"join": func(v []string) string { return strings.Join(v, ", ") },
		"unix": func(t int64) string { return Ago(time.Since(time.Unix(t, 0))) },
		"when": func(t time.Time) string { return t.Local().Format("02.01. 15:04") },
	}).Parse(page)
	if err != nil {
		return nil, err
	}
	name := "nixagent" + port
	same := func(v string) bool { return subtle.ConstantTimeCompare([]byte(v), secret) == 1 }
	mux := http.NewServeMux()
	// Every page passes through here. There are only GET pages, and the server
	// has no key that could order anything.
	show := func(pattern, part string, build func(r *http.Request, data map[string]any) error) {
		mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, r *http.Request) {
			// A foreign website cannot read this page through a rebound DNS name.
			if h, _, _ := net.SplitHostPort(r.Host); h != "localhost" && h != host {
				http.Error(w, "непознат адрес", http.StatusForbidden)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
			if key := r.URL.Query().Get("key"); part == "machines" && key != "" && s.Store.useLogin(key) {
				http.SetCookie(w, &http.Cookie{Name: name, Value: string(secret), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 30 * 86400})
				// A plain redirect would drop the strict cookie when the link was opened from another program.
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprint(w, `<!doctype html><meta http-equiv="refresh" content="0;url=/">`)
				return
			}
			if c, err := r.Cookie(name); err != nil || !same(c.Value) {
				http.Error(w, "Изпълнете nixagentctl dashboard и отворете адреса.", http.StatusForbidden)
				return
			}
			waiting, err := s.Store.Waiting()
			data := map[string]any{"Part": part, "Now": time.Now().Format("15:04:05"), "Waiting": waiting, "Refresh": 10, "Query": ""}
			if err == nil {
				err = build(r, data)
			}
			if errors.Is(err, errNoMachine) {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			var out strings.Builder
			if err := tmpl.Execute(&out, data); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, out.String())
		})
	}
	show("/{$}", "machines", func(r *http.Request, data map[string]any) error {
		cards, err := s.cards(time.Now())
		if err != nil {
			return err
		}
		data["Groups"] = grouped(cards)
		if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
			data["Query"], data["Hits"], data["Refresh"] = q, s.Store.search(cards, q), 0
		}
		return nil
	})
	show("/machine/{id}", "machine", func(r *http.Request, data map[string]any) error {
		now := time.Now()
		m, err := s.Store.Find(r.PathValue("id"))
		if err != nil {
			return err
		}
		t, err := s.Store.Trust()
		if err != nil {
			return err
		}
		v, err := s.Store.view(m, t.Trust.Seq, now)
		if err != nil {
			return err
		}
		var inv *proto.Inventory
		stored, err := s.Store.Inventory(m.ID)
		if err == nil {
			inv = &stored.Inventory
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		relays, err := s.Store.Relays()
		if err != nil {
			return err
		}
		through := []string{}
		if inv != nil {
			for _, a := range inv.Network.Meeting {
				if n := relayName(relays, a); !slices.Contains(through, n) {
					through = append(through, n)
				}
			}
		}
		period := r.URL.Query().Get("period")
		if periods[period] == 0 {
			period = "24h"
		}
		from := now.Add(-periods[period])
		data["V"], data["Inv"], data["Received"], data["Through"] = v, inv, stored.Seen, through
		data["Charts"], data["Period"], data["Refresh"] = charts(s.Store.history(m.ID, from), from, now), period, 30
		results, _ := s.Store.Results(m.ID, 10)
		slices.Reverse(results)
		data["Results"] = results
		return nil
	})
	show("/relays", "relays", func(r *http.Request, data map[string]any) error {
		relays, err := s.Store.Relays()
		if err != nil {
			return err
		}
		cards, err := s.cards(time.Now())
		if err != nil {
			return err
		}
		data["Relays"] = relayCards(relays, cards)
		return nil
	})
	show("/pending", "pending", func(*http.Request, map[string]any) error { return nil })
	return &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second}, nil
}

func relayName(relays []Relay, address string) string {
	for _, r := range relays {
		if r.Name != "" && slices.Contains(r.Addresses, address) {
			return r.Name
		}
	}
	return address
}

type relayCard struct {
	Relay
	// Users reported a TCP connection to one of the relay endpoints.
	Users []Machine
	// Host is the machine of the relay itself, when it has an agent.
	Host    *Machine
	Traffic *proto.RelayStatus
}

func relayCards(relays []Relay, cards []card) []relayCard {
	out := []relayCard{}
	for _, r := range relays {
		c := relayCard{Relay: r}
		for _, m := range cards {
			if m.Machine.ID == r.MachineID && r.MachineID != "" {
				host := m.Machine
				c.Host = &host
				if m.Online {
					c.Traffic = m.Status.Report.Relay
				}
			}
			if !m.Online {
				continue
			}
			if slices.ContainsFunc(m.Meeting, func(a string) bool { return slices.Contains(r.Addresses, a) }) {
				c.Users = append(c.Users, m.Machine)
			}
		}
		out = append(out, c)
	}
	return out
}

// Amount also suits small numbers, such as the speed of a quiet connection.
func Amount(n uint64) string {
	v, unit := float64(n), "B"
	for _, next := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if v < 1024 {
			break
		}
		v, unit = v/1024, next
	}
	if unit == "B" || v >= 100 {
		return fmt.Sprintf("%.0f %s", v, unit)
	}
	return fmt.Sprintf("%.1f %s", v, unit)
}

// Short shows the readable part of a store path.
func Short(p string) string {
	p = strings.TrimPrefix(p, "/nix/store/")
	if len(p) > 33 {
		return p[33:] + " (" + p[:7] + ")"
	}
	return p
}
