package hub

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestForgottenSampleIsRemoved(t *testing.T) {
	s := open(t, Store{Dir: t.TempDir()})
	mkdir(t, s.machine("old"))
	mkdir(t, s.machine("new"))
	for _, id := range []string{"old", "new"} {
		if _, err := s.saveProcesses(id, ProcessView{Seq: 1}); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(s.machine("old", "processes.json"), past, past); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.forgetSamples(ctx)
	_, old := s.Processes("old", 1)
	_, fresh := s.Processes("new", 1)
	if old || !fresh {
		t.Fatal(old, fresh)
	}
}

func TestAmount(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 B", 1000: "1000 B", 1536: "1.5 KiB", 200 << 20: "200 MiB", 3 << 40: "3.0 TiB"} {
		if got := Amount(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}

func TestSpeeds(t *testing.T) {
	start := time.Now()
	at := func(minutes int, rx uint64) sample {
		return sample{Time: start.Add(time.Duration(minutes) * time.Minute), Uptime: 90000, Traffic: &proto.Traffic{Rx: rx, Tx: rx, Cards: []string{"eth0"}}}
	}
	// A new boot that has already moved more bytes, and another card.
	booted, card := at(75, 90000), at(80, 99000)
	booted.Uptime, card.Traffic.Cards = 60, []string{"eth0", "eth1"}
	// A normal step, a restart of the counters, a long gap and an older agent.
	all := []sample{at(0, 0), at(5, 3000), at(10, 100), at(60, 9000), {Time: start.Add(65 * time.Minute)}, at(70, 9100), booted, card}
	speeds(all)
	for i, s := range all {
		if s.measured != (i == 1) {
			t.Fatalf("%d: %+v", i, s)
		}
	}
	if all[1].rx != 10 || all[1].tx != 10 {
		t.Fatalf("%+v", all[1])
	}
	if got := charts(all, start, start.Add(time.Hour*2)); len(got) != 4 {
		t.Fatal(len(got))
	}
}
