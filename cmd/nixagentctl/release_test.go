package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

// hidden leaves out the newest release.
type hidden struct{ hub.Registry }

func (h hidden) Releases(id string) ([]proto.Release, error) {
	all, err := h.Registry.Releases(id)
	return all[:len(all)-1], err
}

func TestApplyNoticesAHiddenRelease(t *testing.T) {
	dir := t.TempDir()
	s, keys := hub.Store{Dir: filepath.Join(dir, "hub")}, filepath.Join(dir, "keys")
	if err := s.Init([]string{"localhost:1"}, keys); err != nil {
		t.Fatal(err)
	}
	a := app{context.Background(), hub.Admin{Registry: hub.Remember(s, keys)}, keys}
	if _, _, err := a.store.Invite("pc1", "test", keys, time.Hour); err != nil {
		t.Fatal(err)
	}
	key, _ := files.ReadKey(filepath.Join(keys, "release.key"))
	for _, path := range []string{"/nix/store/old", "/nix/store/new"} {
		if _, err := a.store.AddRelease("pc1", proto.Release{Path: path, Expires: time.Now().Add(time.Hour)}, key); err != nil {
			t.Fatal(err)
		}
	}
	m, err := a.store.Find("pc1")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := a.pick(m, 0); err != nil || r.Seq != 2 {
		t.Fatal(r, err)
	}
	a.store.Registry = hidden{a.store.Registry}
	if r, err := a.pick(m, 0); err == nil {
		t.Error("старото издание е избрано като най-ново", r.Seq)
	}
	if r, err := a.pick(m, 1); err != nil || r.Path != "/nix/store/old" {
		t.Error("изрично избраното издание е отказано", r, err)
	}
}

func TestEscapedConfigKeepsItsContent(t *testing.T) {
	in := map[string]string{"f": "ред\n\tтаб \u009b2J \x7f \U000e0001 край"}
	data, _ := json.MarshalIndent(in, "", "  ")
	out := escapeJSON(data)
	var back map[string]string
	if err := json.Unmarshal([]byte(out), &back); err != nil || back["f"] != in["f"] {
		t.Fatalf("%q %v", back["f"], err)
	}
	if strings.ContainsAny(out, "\u009b\x7f\U000e0001") {
		t.Fatalf("%q", out)
	}
}
