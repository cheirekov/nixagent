package hub

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

type InventoryView struct {
	Seen      time.Time       `json:"seen"`
	Hash      string          `json:"hash"`
	Inventory proto.Inventory `json:"inventory"`
}

func (s Store) Inventory(id string) (InventoryView, error) {
	var v InventoryView
	err := files.ReadJSON(s.machine(id, "inventory.json"), &v)
	return v, err
}

// Keep only the list fields in memory. Requests for one machine share the
// same lock so an old upload cannot undo a later disabled poll.
type inventoryState struct {
	mu      sync.Mutex
	wanted  string
	file    os.FileInfo
	hash    string
	summary inventorySummary
}

func (s *Server) inventoryState(id string) *inventoryState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inventories == nil {
		s.inventories = make(map[string]*inventoryState)
	}
	if s.inventories[id] == nil {
		s.inventories[id] = new(inventoryState)
	}
	return s.inventories[id]
}

func (v *inventoryState) remember(file os.FileInfo, inv InventoryView) {
	n := inv.Inventory.Network
	v.file, v.hash = file, inv.Hash
	v.summary = inventorySummary{Addresses: listAddresses(n), VPNs: vpnKinds(n), Meeting: n.Meeting}
}

// The caller holds v.mu. Atomic replacement changes the inode.
func (v *inventoryState) load(s Store, id string) bool {
	fi, err := os.Stat(s.machine(id, "inventory.json"))
	if err != nil {
		return false
	}
	if v.file != nil && os.SameFile(v.file, fi) && fi.ModTime() == v.file.ModTime() && fi.Size() == v.file.Size() {
		return true
	}
	inv, err := s.Inventory(id)
	if err != nil {
		return false
	}
	v.remember(fi, inv)
	return true
}

func (s *Server) inventorySummary(id string) inventorySummary {
	v := s.inventoryState(id)
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.load(s.Store, id) {
		return inventorySummary{}
	}
	return v.summary
}

func (s *Server) wantInventory(id, hash string) bool {
	if hash == "" { // An older agent or no sample ready yet.
		return false
	}
	v := s.inventoryState(id)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.wanted = hash
	if hash == proto.InventoryDisabled {
		v.remember(nil, InventoryView{})
		if err := os.Remove(s.Store.machine(id, "inventory.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("%s: описът не може да се изтрие: %v", id, err)
		}
		return false
	}
	return !v.load(s.Store, id) || v.hash != hash
}

func (s *Server) inventory(w http.ResponseWriter, r *http.Request) {
	_, m, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var req proto.InventoryRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &req) != nil || req.V != proto.Version || req.Inventory.V != proto.Version {
		http.Error(w, "невалиден опис", http.StatusBadRequest)
		return
	}
	req.Inventory.Limit()
	hash := req.Inventory.Hash()
	if req.Hash != hash {
		http.Error(w, "описът не съвпада с изпратения хеш", http.StatusBadRequest)
		return
	}
	state := s.inventoryState(m.ID)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.wanted != hash {
		http.Error(w, "описът вече не е поискан", http.StatusConflict)
		return
	}
	v := InventoryView{Seen: time.Now().UTC(), Hash: hash, Inventory: req.Inventory}
	if err := files.WriteJSON(s.Store.machine(m.ID, "inventory.json"), v); err != nil {
		http.Error(w, "описът не е записан", http.StatusInternalServerError)
		return
	}
	fi, _ := os.Stat(s.Store.machine(m.ID, "inventory.json"))
	state.remember(fi, v)
	reply(w, struct{}{})
}
