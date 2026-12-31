package hub

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServeNetworkFollowsNewPeers(t *testing.T) {
	dir := t.TempDir()
	s := open(t, Store{Dir: filepath.Join(dir, "hub")})
	if err := s.Init([]string{"localhost:7443"}, filepath.Join(dir, "keys")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNetwork([]string{"tcp://one.example.com:1"}); err != nil {
		t.Fatal(err)
	}
	seen := filepath.Join(dir, "seen")
	bin := filepath.Join(dir, "core")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$@\" >> "+seen+"\nexec sleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeNetwork(ctx, bin, "7443") }()
	wait := func(text string) {
		t.Helper()
		for range 100 {
			if data, _ := os.ReadFile(seen); strings.Contains(string(data), text) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("EasyTier was not started with %s", text)
	}
	wait("one.example.com")
	if _, err := s.SetNetwork([]string{"tcp://one.example.com:1", "tcp://two.example.com:1"}); err != nil {
		t.Fatal(err)
	}
	wait("two.example.com")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
