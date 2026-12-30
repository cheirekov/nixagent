package proto

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestInventoryLimit(t *testing.T) {
	raw := "\x1b[2J\n\t\u202e" + strings.Repeat("Б", 1000)
	i := Inventory{V: Version, Unavailable: make([]string, 99), Services: make([]Service, 10000), Packages: make([]Package, 10000)}
	i.Network.Interfaces = make([]Interface, 1000)
	i.Network.Interfaces[0] = Interface{Name: raw, Addrs: []string{raw}}
	i.Services[0].Description = raw
	i.Packages[0].Version = raw
	i.Limit()
	if len(i.Network.Interfaces) > 256 || len(i.Services) > 4096 || len(i.Packages) > 8192 || len(i.Unavailable) > 3 {
		t.Fatal("unbounded lists")
	}
	for _, s := range []string{i.Network.Interfaces[0].Name, i.Network.Interfaces[0].Addrs[0], i.Services[0].Description, i.Packages[0].Version} {
		if !utf8.ValidString(s) || len(s) > 320 || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) != -1 {
			t.Fatal("unsafe text")
		}
	}
	first := i.Hash()
	i.Limit()
	if first != i.Hash() {
		t.Fatal("unstable limit")
	}
	for _, v := range []any{PollRequest{}, PollResponse{}} {
		data, _ := json.Marshal(v)
		if strings.Contains(string(data), "inventory") {
			t.Fatal("legacy wire format")
		}
	}
}
