package proto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

const InventoryDisabled = "disabled"

type Inventory struct {
	V           int         `json:"v"`
	Network     NetworkInfo `json:"network"`
	Services    []Service   `json:"services"`
	Packages    []Package   `json:"packages"`
	Unavailable []string    `json:"unavailable"`
}

type NetworkInfo struct {
	Interfaces []Interface `json:"interfaces"`
	Routes     []Route     `json:"routes"`
	DNS        []string    `json:"dns"`
	VPNs       []VPN       `json:"vpns"`
	Listeners  []Listener  `json:"listeners"`
	Meeting    []string    `json:"meeting"`
}

type Interface struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	MAC   string   `json:"mac"`
	Up    bool     `json:"up"`
	MTU   int      `json:"mtu"`
	Addrs []string `json:"addrs"`
}

type Route struct {
	Dest      string `json:"dest"`
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
	Metric    int    `json:"metric"`
}

type VPN struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Interface string `json:"interface"`
	Service   string `json:"service"`
	Active    bool   `json:"active"`
}

type Listener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	User  string `json:"user"`
	// Service is empty for sockets of the kernel. It is omitted when empty, so
	// the hash of an older agent stays the same.
	Service string `json:"service,omitempty"`
}

type Service struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Enabled     string `json:"enabled"`
	User        string `json:"user"`
	Restart     string `json:"restart"`
	Restarts    int    `json:"restarts"`
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type InventoryRequest struct {
	V         int       `json:"v"`
	Hash      string    `json:"hash"`
	Inventory Inventory `json:"inventory"`
}

func (i Inventory) Hash() string {
	data, _ := json.Marshal(i)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cleanFields(fields ...*string) {
	for _, f := range fields {
		*f = strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return '?'
			}
			return r
		}, *f)
		if len(*f) > 320 {
			end := 320
			for !utf8.RuneStart((*f)[end]) {
				end--
			}
			*f = (*f)[:end]
		}
	}
}

func limitStrings(values []string, n int) []string {
	values = values[:min(len(values), n)]
	for j := range values {
		cleanFields(&values[j])
	}
	return values
}

// Limit also runs before hashing on the agent so both ends agree on the stored data.
func (i *Inventory) Limit() {
	i.Unavailable = limitStrings(i.Unavailable, 3)
	n := &i.Network
	n.DNS = limitStrings(n.DNS, 32)
	n.Meeting = limitStrings(n.Meeting, 64)
	n.Interfaces = n.Interfaces[:min(len(n.Interfaces), 256)]
	for j := range n.Interfaces {
		v := &n.Interfaces[j]
		cleanFields(&v.Name, &v.Kind, &v.MAC)
		v.Addrs = limitStrings(v.Addrs, 64)
	}
	n.Routes = n.Routes[:min(len(n.Routes), 2048)]
	for j := range n.Routes {
		v := &n.Routes[j]
		cleanFields(&v.Dest, &v.Gateway, &v.Interface)
	}
	n.VPNs = n.VPNs[:min(len(n.VPNs), 256)]
	for j := range n.VPNs {
		v := &n.VPNs[j]
		cleanFields(&v.Name, &v.Kind, &v.Interface, &v.Service)
	}
	n.Listeners = n.Listeners[:min(len(n.Listeners), 4096)]
	for j := range n.Listeners {
		v := &n.Listeners[j]
		cleanFields(&v.Proto, &v.Addr, &v.User, &v.Service)
	}
	i.Services = i.Services[:min(len(i.Services), 4096)]
	for j := range i.Services {
		v := &i.Services[j]
		cleanFields(&v.Name, &v.Description, &v.Active, &v.Sub, &v.Enabled, &v.User, &v.Restart)
	}
	i.Packages = i.Packages[:min(len(i.Packages), 8192)]
	for j := range i.Packages {
		v := &i.Packages[j]
		cleanFields(&v.Name, &v.Version)
	}
}
