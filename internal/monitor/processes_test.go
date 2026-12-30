package monitor

import (
	"os"
	"testing"
	"time"
)

func TestParseStat(t *testing.T) {
	line := "42 (a) b\x1b[2J) R 1 42 42 0 -1 4194304 1 2 3 4 150 50 7 8 20 0 1 0 9000 1000000 25 184467 1 1"
	p, at, ok := parseStat(line)
	if !ok || p.Name != "a) b?[2J" || p.State != "R" || at.ticks != 200 || at.start != 9000 || p.Memory != 25*uint64(os.Getpagesize()) {
		t.Fatalf("%+v %+v %v", p, at, ok)
	}
	for _, bad := range []string{"", "1 (x", "1 (x) R 1 2", ") 1 ("} {
		if _, _, ok := parseStat(bad); ok {
			t.Fatal(bad)
		}
	}
}

func TestProcessesFindABusyOne(t *testing.T) {
	var p Processes
	for _, x := range p.Sample().Processes {
		if x.CPU != 0 {
			t.Fatal("CPU use without a comparison")
		}
	}
	for end := time.Now().Add(400 * time.Millisecond); time.Now().Before(end); {
	}
	s := p.Sample()
	if s.Total == 0 || s.MemTotal == 0 || len(s.Processes) > 30 {
		t.Fatalf("%+v", s)
	}
	for _, x := range s.Processes {
		if x.PID == os.Getpid() {
			if x.CPU < 20 || x.Memory == 0 || x.User == "" {
				t.Fatalf("%+v", x)
			}
			return
		}
	}
	t.Fatal("this process is missing")
}
