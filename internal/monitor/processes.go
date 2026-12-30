package monitor

import (
	"cmp"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/cheirekov/nixagent/internal/proto"
)

// The kernel reports process times in this unit on every supported platform.
const ticksPerSecond = 100

type processTime struct {
	start, ticks uint64
}

// Processes compares two readings of /proc. It keeps nothing running between them.
type Processes struct {
	last  map[int]processTime
	at    time.Time
	users map[string]string
}

// Sample lists the processes that use the most CPU and memory. It reports only
// the short name, because a full command line can contain a password. The first
// call only prepares the comparison and shows no CPU use.
func (p *Processes) Sample() proto.ProcessSample {
	if p.users == nil {
		p.users = localUsers()
	}
	now := time.Now()
	elapsed := now.Sub(p.at).Seconds()
	times := map[int]processTime{}
	all := []proto.Process{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// A process may end at any moment.
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		proc, t, ok := parseStat(string(data))
		if !ok {
			continue
		}
		proc.PID, times[pid] = pid, t
		if before, ok := p.last[pid]; ok && before.start == t.start && t.ticks >= before.ticks && elapsed > 0 {
			proc.CPU = float64(t.ticks-before.ticks) / ticksPerSecond / elapsed * 100
		}
		var st syscall.Stat_t
		if syscall.Stat("/proc/"+e.Name(), &st) == nil {
			proc.User = strconv.FormatUint(uint64(st.Uid), 10)
			if name := p.users[proc.User]; name != "" {
				proc.User = name
			}
		}
		all = append(all, proc)
	}
	p.last, p.at = times, now
	mem := keyValues("/proc/meminfo", ":")
	kib := func(k string) uint64 {
		v, _ := strconv.ParseUint(strings.TrimSuffix(mem[k], " kB"), 10, 64)
		return v * 1024
	}
	load, _ := strconv.ParseFloat(strings.SplitN(FirstLine("/proc/loadavg"), " ", 2)[0], 64)
	return proto.ProcessSample{
		Time: now.UTC(), Total: len(all), Load1: load,
		MemTotal: kib("MemTotal"), MemAvailable: kib("MemAvailable"), Processes: busiest(all),
	}
}

func busiest(all []proto.Process) []proto.Process {
	const each = 15
	slices.SortFunc(all, func(a, b proto.Process) int { return cmp.Compare(b.Memory, a.Memory) })
	out := slices.Clone(all[:min(each, len(all))])
	slices.SortStableFunc(all, func(a, b proto.Process) int { return cmp.Compare(b.CPU, a.CPU) })
	for _, p := range all[:min(each, len(all))] {
		if p.CPU > 0 && !slices.ContainsFunc(out, func(o proto.Process) bool { return o.PID == p.PID }) {
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, func(a, b proto.Process) int { return cmp.Compare(b.CPU, a.CPU) })
	return out
}

// parseStat reads one line of /proc/PID/stat. The name can contain spaces and brackets.
func parseStat(line string) (proto.Process, processTime, bool) {
	var p proto.Process
	var t processTime
	open, end := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
	if open < 0 || end < open {
		return p, t, false
	}
	// The first field here is the third one in proc_pid_stat(5).
	f := strings.Fields(line[end+1:])
	if len(f) < 22 {
		return p, t, false
	}
	utime, err1 := strconv.ParseUint(f[11], 10, 64)
	stime, err2 := strconv.ParseUint(f[12], 10, 64)
	start, err3 := strconv.ParseUint(f[19], 10, 64)
	pages, err4 := strconv.ParseUint(f[21], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return p, t, false
	}
	p.Name, p.State, p.Memory = Printable(line[open+1:end]), f[0], pages*uint64(os.Getpagesize())
	return p, processTime{start: start, ticks: utime + stime}, true
}

// Printable removes control characters. A process chooses its own name and could
// otherwise send commands to the administrator's terminal.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// localUsers reads only the local file. A directory service could make a sample
// wait, so its users appear as numbers.
func localUsers() map[string]string {
	out := map[string]string{}
	data, _ := os.ReadFile("/etc/passwd")
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 {
			out[f[2]] = Printable(f[0])
		}
	}
	return out
}
