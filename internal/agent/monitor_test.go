package agent

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestMonitorSocket(t *testing.T) {
	const good = `{"mem_total":100,"mem_available":55,"cpus":2,"disks":[{"mount":"/","total":100,"free":55}],"failed_units":[]}`
	for _, tc := range []struct{ name, data, alarm string }{
		{"good", good, ""},
		{"no systemd", strings.Replace(good, "[]", "null", 1), "неизвестно"},
		{"broken", "{", "мониторът"},
		{"empty", "{}", "мониторът"},
		{"oversize", good + strings.Repeat(" ", 128<<10), "мониторът"},
		{"system from monitor", good[:len(good)-1] + `,"system":"/nix/store/fake"}`, "мониторът"},
		{"trailing", good + good, "мониторът"},
		{"missing socket", "", "мониторът"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "m")
			if tc.data != "" {
				l, err := net.Listen("unix", path)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				go func() {
					c, e := l.Accept()
					if e == nil {
						defer c.Close()
						c.Write([]byte(tc.data))
					}
				}()
			}
			a := Agent{MonitorSocket: path, Mode: ModeReport, Kind: proto.KindNixOS}
			r := a.collect(context.Background())
			if r.Time.IsZero() || r.System == "/nix/store/fake" || r.MonitorUnavailable != (tc.alarm == "мониторът") {
				t.Fatalf("%+v", r)
			}
			if r.MonitorUnavailable && r.MemTotal != 0 {
				t.Fatal("privileged fallback or partial report")
			}
			b, err := json.Marshal(r)
			if err != nil || !strings.Contains(string(b), `"mem_total":`) {
				t.Fatalf("report format: %s %v", b, err)
			}
			var report proto.Report
			if err := json.Unmarshal(b, &report); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			alarms := hub.Alarms(hub.Machine{Key: []byte{1}, NextOrder: 1}, hub.Status{Seen: now, Report: report}, nil, "", 0, now)
			if (tc.alarm == "" && len(alarms) != 0) || (tc.alarm != "" && (len(alarms) != 1 || !strings.Contains(alarms[0], tc.alarm))) {
				t.Fatalf("alarms: %v", alarms)
			}
		})
	}
}

func TestMonitorFailureAndRecovery(t *testing.T) {
	s, addr := setup(t)
	defer serve(t, s, addr)()
	a := enroll(t, s, "pc1")
	a.MonitorSocket = filepath.Join(t.TempDir(), "m")
	m, err := s.Find("pc1")
	if err != nil {
		t.Fatal(err)
	}
	start(t, a)
	history := filepath.Join(s.Dir, "machines", m.ID, "history.jsonl")
	eventually(t, "heartbeat without monitor", func() bool {
		st, err := s.Status(m.ID)
		return err == nil && !st.Seen.IsZero() && st.Report.MonitorUnavailable
	})
	if _, err := os.Stat(history); !os.IsNotExist(err) {
		t.Fatalf("invalid measurement reached history: %v", err)
	}
	l, err := net.Listen("unix", a.MonitorSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			json.NewEncoder(c).Encode(proto.Measurements{CPUs: 2, MemTotal: 100, MemAvailable: 55, Disks: []proto.Disk{{Mount: "/", Total: 100, Free: 55}}, FailedUnits: []string{}})
			c.Close()
		}
	}()
	eventually(t, "history after recovery", func() bool {
		b, err := os.ReadFile(history)
		return err == nil && strings.Contains(string(b), `"mem_available":55`)
	})
	st, err := s.Status(m.ID)
	if err != nil || st.Report.MonitorUnavailable || st.Report.MemAvailable != 55 {
		t.Fatalf("recovery: %+v %v", st, err)
	}
}
