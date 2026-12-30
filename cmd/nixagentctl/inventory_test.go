package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestInventoryTable(t *testing.T) {
	v := hub.InventoryView{Inventory: proto.Inventory{
		V:           proto.Version,
		Unavailable: []string{"services"},
		Network:     proto.NetworkInfo{DNS: []string{"192.0.2.1"}},
		Packages:    []proto.Package{{Name: "hello", Version: "2.12"}},
	}}
	var out bytes.Buffer
	if err := printInventory(&out, v); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Липсват данни за услуги", "192.0.2.1", "hello", "2.12"} {
		if !strings.Contains(out.String(), field) {
			t.Fatal(out.String())
		}
	}
}
