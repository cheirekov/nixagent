package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

// AgentVersion is set at build time.
var AgentVersion = "dev"

func resolve(path string) string {
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	return p
}

// Source is what the installed configuration says about its own origin.
type Source struct {
	Revision string   `json:"revision"`
	Origin   string   `json:"origin"`
	Export   []string `json:"export"`
}

func (a *Agent) source() Source {
	var s Source
	data, err := os.ReadFile(a.SourceFile)
	if err == nil {
		_ = json.Unmarshal(data, &s)
	}
	return s
}

func (a *Agent) currentSystem() string {
	if a.Kind == proto.KindHome {
		home, _ := os.UserHomeDir()
		for _, p := range []string{
			filepath.Join(home, ".local/state/nix/profiles/home-manager"),
			filepath.Join("/nix/var/nix/profiles/per-user", os.Getenv("USER"), "home-manager"),
		} {
			if r := resolve(p); r != "" {
				return r
			}
		}
		return ""
	}
	return resolve(currentLink)
}

func rebootNeeded() bool {
	for _, part := range []string{"kernel", "initrd", "kernel-modules"} {
		booted, current := resolve("/run/booted-system/"+part), resolve("/run/current-system/"+part)
		if booted != "" && current != "" && booted != current {
			return true
		}
	}
	return false
}

func (a *Agent) collect(ctx context.Context) proto.Report {
	var metrics proto.Measurements
	var err error
	if a.MonitorSocket != "" {
		metrics, err = readMonitor(ctx, a.MonitorSocket)
	} else {
		metrics = monitor.Collect(ctx, a.Kind == proto.KindHome)
	}
	host, _ := os.Hostname()
	r := proto.Report{
		Time: time.Now().UTC(), AgentVersion: AgentVersion, Capabilities: a.capabilities(),
		Hostname: host, OS: monitor.OSName(), Kernel: monitor.FirstLine("/proc/sys/kernel/osrelease"),
		System: a.currentSystem(), Revision: a.source().Revision,
		Measurements: metrics, MonitorUnavailable: err != nil,
	}
	r.Traffic = monitor.Traffic()
	// An old file belongs to a relay that no longer runs.
	if v, err := monitor.ReadRelay(monitor.RelayFile); err == nil && time.Since(time.Unix(v.Checked, 0)) < 5*time.Minute {
		r.Relay = v
	}
	if a.Kind == proto.KindNixOS {
		r.RebootNeeded = rebootNeeded()
	}
	a.mu.Lock()
	r.Staged, r.StagedRelease, r.Activity = a.state.Staged, a.state.StagedRelease, a.activity
	a.mu.Unlock()
	return r
}

// A failed monitor must not stop heartbeats or trigger a privileged retry.
func readMonitor(ctx context.Context, path string) (proto.Measurements, error) {
	var zero proto.Measurements
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return zero, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	const limit = 128 << 10
	b, err := io.ReadAll(io.LimitReader(c, limit+1))
	if err != nil {
		return zero, err
	}
	if len(b) > limit {
		return zero, errors.New("твърде голям отчет от монитора")
	}
	var m proto.Measurements
	if err := proto.DecodeStrict(b, &m); err != nil {
		return zero, err
	}
	if m.CPUs < 1 || m.MemTotal == 0 || m.MemAvailable > m.MemTotal || len(m.Disks) == 0 {
		return zero, errors.New("непълен отчет от монитора")
	}
	return m, nil
}
