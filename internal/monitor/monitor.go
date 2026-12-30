// Package monitor reads local telemetry without access to agent state.
package monitor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cheirekov/nixagent/internal/proto"
)

func FirstLine(path string) string {
	data, _ := os.ReadFile(path)
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSpace(line)
}

func OSName() string { return keyValues("/etc/os-release", "=")["PRETTY_NAME"] }

func keyValues(path, sep string) map[string]string {
	out := map[string]string{}
	data, _ := os.ReadFile(path)
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, sep); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"")
		}
	}
	return out
}

func FailedUnits(ctx context.Context, user bool) ([]string, error) {
	args := []string{"--failed", "--no-legend", "--plain", "--no-pager"}
	if user {
		args = append([]string{"--user"}, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", args...).Output()
	if err != nil {
		return nil, err
	}
	units := []string{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			units = append(units, f[0])
		}
	}
	return units, nil
}

func disks() []proto.Disk {
	out := []proto.Disk{}
	seen := map[string]bool{}
	for _, m := range []string{"/", "/nix", "/home", "/boot"} {
		var s syscall.Statfs_t
		var st syscall.Stat_t
		if syscall.Statfs(m, &s) != nil || syscall.Stat(m, &st) != nil {
			continue
		}
		dev := strconv.FormatUint(uint64(st.Dev), 10)
		if seen[dev] || s.Blocks == 0 {
			continue
		}
		seen[dev] = true
		out = append(out, proto.Disk{Mount: m, Total: s.Blocks * uint64(s.Bsize), Free: s.Bavail * uint64(s.Bsize)})
	}
	return out
}

func temperature() float64 {
	hottest := 0.0
	zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	sensors, _ := filepath.Glob("/sys/class/hwmon/hwmon*/temp*_input")
	for _, z := range append(zones, sensors...) {
		v, err := strconv.ParseFloat(FirstLine(z), 64)
		// Unconnected sensors report nonsense values.
		if c := v / 1000; err == nil && c < 125 && c > hottest {
			hottest = c
		}
	}
	return hottest
}

// Collect also serves Home Manager, where the agent already runs as the user.
func Collect(ctx context.Context, user bool) proto.Measurements {
	mem := keyValues("/proc/meminfo", ":")
	kib := func(k string) uint64 {
		v, _ := strconv.ParseUint(strings.TrimSuffix(mem[k], " kB"), 10, 64)
		return v * 1024
	}
	load, _ := strconv.ParseFloat(strings.SplitN(FirstLine("/proc/loadavg"), " ", 2)[0], 64)
	up, _ := strconv.ParseFloat(strings.SplitN(FirstLine("/proc/uptime"), " ", 2)[0], 64)
	units, _ := FailedUnits(ctx, user)
	return proto.Measurements{
		Uptime: uint64(up), CPUs: runtime.NumCPU(), Load1: load,
		MemTotal: kib("MemTotal"), MemAvailable: kib("MemAvailable"),
		SwapTotal: kib("SwapTotal"), SwapFree: kib("SwapFree"),
		Disks: disks(), TempC: temperature(), FailedUnits: units,
	}
}
