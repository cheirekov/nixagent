package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/internal/monitor"
	"github.com/cheirekov/nixagent/internal/proto"
)

// Only the polling goroutine consumes results. At most one collection and one
// upload run at a time, even if a command or the hub stops answering.
type inventoryState struct {
	collecting chan proto.InventoryRequest
	uploading  chan error
	retry      time.Time
	cache      inventoryCache
}

func (a *Agent) prepareInventory(ctx context.Context, system string) proto.InventoryRequest {
	if !a.Inventory {
		return proto.InventoryRequest{Hash: proto.InventoryDisabled}
	}
	s := &a.inventory
	if s.uploading != nil {
		select {
		case err := <-s.uploading:
			s.uploading = nil
			if err != nil {
				log.Print("описът не е записан, ще опитам отново след минута")
				s.retry = time.Now().Add(time.Minute)
			}
		default:
		}
	}
	var sample proto.InventoryRequest
	select {
	case sample = <-s.collecting:
		s.collecting = nil
	default:
	}
	if s.collecting == nil {
		systemChanged := s.cache.system != system
		if systemChanged {
			sample = proto.InventoryRequest{}
		}
		notify := systemChanged || s.cache.refreshed.IsZero()
		a.mu.Lock()
		peers := union(a.Peers, union(a.notice.Peers, a.previous))
		a.mu.Unlock()
		s.collecting = make(chan proto.InventoryRequest, 1)
		go func(done chan<- proto.InventoryRequest) {
			i := s.cache.collect(ctx, a.Kind, system, peers)
			i.Limit()
			req := proto.InventoryRequest{V: proto.Version, Hash: i.Hash(), Inventory: i}
			if data, _ := json.Marshal(req); len(data) > 1<<20 {
				log.Print("описът надхвърля 1 MiB")
				req = proto.InventoryRequest{}
			}
			done <- req
			if notify && ctx.Err() == nil {
				signal(a.wake)
			}
		}(s.collecting)
	}
	if s.uploading != nil || time.Now().Before(s.retry) {
		return proto.InventoryRequest{}
	}
	return sample
}

func (a *Agent) sendInventory(ctx context.Context, c *http.Client, addr string, req proto.InventoryRequest) {
	a.inventory.uploading = make(chan error, 1)
	go func(done chan<- error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		done <- post(ctx, c, addr, "/v1/inventory", req, &struct{}{})
	}(a.inventory.uploading)
}

type inventoryCache struct {
	system    string
	refreshed time.Time
	services  []proto.Service
	vpns      []proto.VPN
	packages  []proto.Package
	sockets   monitor.Sockets
}

func (c *inventoryCache) collect(ctx context.Context, kind, system string, peers []string) proto.Inventory {
	i := proto.Inventory{V: proto.Version}
	if !readNetwork(ctx, &i.Network, peers) {
		i.Unavailable = append(i.Unavailable, "network")
	}
	nameListeners(i.Network.Listeners, &c.sockets)
	if c.system != system || time.Since(c.refreshed) >= 10*time.Minute {
		c.system, c.refreshed = system, time.Now()
		c.services, c.vpns = services(ctx)
		c.packages = packages(ctx, kind, system)
		// A busy machine right after boot gets another chance in a minute.
		if c.services == nil || c.packages == nil {
			c.refreshed = c.refreshed.Add(-9 * time.Minute)
		}
	}
	// Limit can edit the slices while a previous sample is in flight.
	i.Services = slices.Clone(c.services)
	i.Packages = slices.Clone(c.packages)
	if i.Services == nil {
		i.Unavailable = append(i.Unavailable, "services")
	}
	if i.Packages == nil {
		i.Unavailable = append(i.Unavailable, "packages")
	}
	i.Network.VPNs = append(i.Network.VPNs, c.vpns...)
	return i
}

type inventoryOutput struct{ data bytes.Buffer }

func (b *inventoryOutput) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 4<<20 {
		return 0, errors.New("output too large")
	}
	return b.data.Write(p)
}

func inventoryCommand(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	var out inventoryOutput
	cmd.Stdout = &out
	err := cmd.Run()
	if err != nil {
		log.Printf("описът не е пълен, %s: %v", name, cmp.Or(ctx.Err(), err))
		return "", err
	}
	return out.data.String(), nil
}

func services(ctx context.Context) ([]proto.Service, []proto.VPN) {
	const props = "Id,Description,ActiveState,SubState,UnitFileState,User,Restart,NRestarts,Type,LoadState"
	args := []string{"show", "--all", "--no-pager", "--property=" + props, "--", "*.service"}
	// The glob only matches loaded units. Also ask for installed VPN units
	// that systemd may have unloaded since they stopped.
	installed := map[string]bool{}
	for _, dir := range []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		units, _ := os.ReadDir(dir)
		for _, u := range units {
			name := u.Name()
			if strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, "@.service") && vpnKind(name) != "" && !installed[name] {
				installed[name] = true
				args = append(args, name)
			}
		}
	}
	data, err := inventoryCommand(ctx, "systemctl", args...)
	if err != nil {
		return nil, nil
	}
	return parseServices(data)
}

func parseServices(data string) ([]proto.Service, []proto.VPN) {
	out := []proto.Service{}
	if strings.TrimSpace(data) == "" {
		return nil, nil
	}
	var vpns []proto.VPN
	for _, block := range strings.Split(strings.TrimSpace(data), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if key, value, ok := strings.Cut(line, "="); ok {
				fields[key] = value
			}
		}
		name := fields["Id"]
		if !strings.HasSuffix(name, ".service") || fields["LoadState"] == "not-found" {
			continue
		}
		// A finished oneshot job proves a tunnel only for wg-quick. Ubuntu's
		// openvpn.service, for example, is an empty umbrella that is always active.
		oneshot := fields["Type"] == "oneshot"
		if kind := vpnKind(name); kind != "" && (!oneshot || strings.HasPrefix(name, "wg-quick") || strings.HasPrefix(name, "wireguard-")) {
			vpns = append(vpns, proto.VPN{Name: strings.TrimSuffix(name, ".service"), Kind: kind, Service: name, Active: fields["ActiveState"] == "active"})
		}
		if oneshot {
			continue
		}
		restarts, _ := strconv.Atoi(fields["NRestarts"])
		out = append(out, proto.Service{Name: name, Description: fields["Description"], Active: fields["ActiveState"], Sub: fields["SubState"], Enabled: fields["UnitFileState"], User: fields["User"], Restart: fields["Restart"], Restarts: restarts})
	}
	slices.SortFunc(out, func(a, b proto.Service) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(vpns, func(a, b proto.VPN) int { return cmp.Compare(a.Service, b.Service) })
	return slices.Compact(out), slices.Compact(vpns)
}

func packages(ctx context.Context, kind, system string) []proto.Package {
	if system == "" {
		return nil
	}
	part := "sw"
	if kind == proto.KindHome {
		part = "home-path"
	}
	path := resolve(filepath.Join(system, part))
	if path == "" {
		return nil
	}
	data, err := inventoryCommand(ctx, "nix-store", "--query", "--references", path)
	if err != nil {
		return nil
	}
	return parsePackages(data)
}

func parsePackages(data string) []proto.Package {
	out := []proto.Package{}
	for _, path := range strings.Fields(data) {
		base := filepath.Base(path)
		if !strings.HasPrefix(path, "/nix/store/") || len(base) <= 33 || base[32] != '-' {
			return nil
		}
		name := base[33:]
		p := proto.Package{Name: name}
		for j := 0; j+1 < len(name); j++ {
			if name[j] == '-' && name[j+1] >= '0' && name[j+1] <= '9' {
				p.Name, p.Version = name[:j], name[j+1:]
				break
			}
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b proto.Package) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	return slices.Compact(out)
}
