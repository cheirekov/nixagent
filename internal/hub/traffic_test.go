package hub

import (
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func TestSpeeds(t *testing.T) {
	start := time.Now()
	at := func(minutes int, rx uint64) sample {
		return sample{Time: start.Add(time.Duration(minutes) * time.Minute), Traffic: &proto.Traffic{Rx: rx, Tx: rx}}
	}
	// A normal step, a restart of the counters, a long gap and an older agent.
	all := []sample{at(0, 0), at(5, 3000), at(10, 100), at(60, 9000), {Time: start.Add(65 * time.Minute)}, at(70, 9100)}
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
