package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestEvent(t *testing.T) {
	keys := t.TempDir()
	key, err := relayKey(keys)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(keys, "nostr.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	e, err := signedEvent(key, "a<>&b")
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`[0,"%s",%d,30078,[["d","nixagent-notice"]],"a<>&b"]`, e.Pub, e.Created)
	if fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) != e.ID || len(e.Sig) != 128 {
		t.Fatal(e)
	}
}

func TestNoticeFile(t *testing.T) {
	a := app{context.Background(), hub.Admin{Registry: hub.Store{Dir: filepath.Join(t.TempDir(), "hub")}}, t.TempDir()}
	if err := a.store.Registry.(hub.Store).Init([]string{"localhost:7443"}, a.keys); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.SetMeeting([]string{"tcp://localhost:11020"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "notice.json")
	if err := a.notice([]string{"https://test/notice.json"}, path); err != nil {
		t.Fatal(err)
	}
	var c proto.Carrier
	if err := files.ReadJSON(path, &c); err != nil || c.Trust == nil || c.Notice == nil {
		t.Fatal(err, c)
	}
	if c, err := a.store.Carrier(); err != nil || c == nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := a.store.Pack("test", "test", "report", nil, a.keys, dir, time.Hour); err != nil {
		t.Fatal(err)
	}
	var p hub.Profile
	if err := files.ReadJSON(filepath.Join(dir, hub.ProfileFile), &p); err != nil || len(p.Notices) != 1 || p.Notices[0] != "https://test/notice.json" {
		t.Fatal(err, p)
	}
}
