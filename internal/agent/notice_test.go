package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestNotice(t *testing.T) {
	s, _ := setup(t)
	net, err := s.SetNetwork([]string{"tcp://old:11020"})
	if err != nil {
		t.Fatal(err)
	}
	c, first, err := s.SignNotice(keys(s), []string{"https://test/notice.json"})
	if err != nil {
		t.Fatal(err)
	}
	again, same, err := s.SignNotice(keys(s), nil)
	if err != nil || !bytes.Equal(again.Notice.Sig, c.Notice.Sig) || same.Seq != first.Seq {
		t.Fatal(err, same)
	}
	a := &Agent{Dir: t.TempDir(), Network: net.Name, PeersFile: filepath.Join(t.TempDir(), "peers"), Notices: []string{"https://test/notice.json"}}
	a.state.Trust, err = s.SignedTrust(keys(s))
	if err != nil {
		t.Fatal(err)
	}
	a.writePeers()
	if _, err := os.Stat(a.PeersFile); !os.IsNotExist(err) {
		t.Fatal("ранен запис на адресите", err)
	}
	if !a.acceptCarriers([]proto.Carrier{c}) || a.acceptCarriers([]proto.Carrier{c}) {
		t.Fatal("повторено известие")
	}
	old, _ := os.Stat(a.PeersFile)
	if old == nil || old.Mode().Perm() != 0644 {
		t.Fatal(old)
	}
	if err := a.loadNotice(); err != nil || len(a.sources()) != 1 || a.acceptCarriers([]proto.Carrier{c}) {
		t.Fatal(err, a.notice)
	}
	info, err := os.Stat(a.path("notice.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(err, info)
	}
	before := key(t, s, "operator")
	wrong := first
	wrong.Seq++
	wrong.Peers = []string{"file://test:123"}
	env, _ := proto.Sign(proto.DomainNotice, before, wrong)
	if a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal("приет е грешен адрес")
	}
	wrong.Peers = net.Peers
	env, _ = proto.Sign(proto.DomainOrder, before, wrong)
	if a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal("приет е грешен подпис")
	}
	wrong.Network = "other"
	env, _ = proto.Sign(proto.DomainNotice, before, wrong)
	if a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal("прието е известие за друга мрежа")
	}
	wrong.Network = net.Name
	if err := os.Rename(filepath.Join(keys(s), "operator.key"), filepath.Join(keys(s), "previous.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := files.EnsureKey(filepath.Join(keys(s), "operator.key")); err != nil {
		t.Fatal(err)
	}
	trust, err := s.UpdateTrust(nil, keys(s), key(t, s, "recovery"), false)
	if err != nil {
		t.Fatal(err)
	}
	rotated, doc, err := s.SignNotice(keys(s), nil)
	if err != nil || doc.Seq != first.Seq || !bytes.Equal(trust.Envelope.Sig, rotated.Trust.Sig) {
		t.Fatal(err, doc)
	}
	if a.acceptCarriers([]proto.Carrier{rotated}) || a.state.Trust.Seq != trust.Trust.Seq {
		t.Fatal("смяната на оператора нулира брояча")
	}
	if err := a.loadNotice(); err != nil || a.notice.Seq != first.Seq {
		t.Fatal(err)
	}
	s.SetNetwork([]string{"udp://new:443"})
	next, newDoc, err := s.SignNotice(keys(s), nil)
	if err != nil || newDoc.Seq != first.Seq+1 {
		t.Fatal(err, newDoc)
	}
	wrong.Seq = 100
	forgery, _ := proto.Sign(proto.DomainNotice, before, wrong)
	if !a.acceptCarriers([]proto.Carrier{{Notice: &forgery}, next, c}) || a.notice.Seq != newDoc.Seq {
		t.Fatal(a.notice)
	}
	peers, err := os.ReadFile(a.PeersFile)
	if err != nil || string(peers) != "udp://new:443\ntcp://old:11020\n" {
		t.Fatal(err, string(peers))
	}
	if err := a.loadNotice(); err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(a.PeersFile)
	if err != nil || os.SameFile(old, current) {
		t.Fatal("пропусната промяна на адресите", err)
	}
	a.writePeers()
	if now, err := os.Stat(a.PeersFile); err != nil || !os.SameFile(current, now) {
		t.Fatal("повторен запис на същите адреси")
	}
	third := newDoc
	third.Seq++
	third.Sources = []string{"https://test/other.json"}
	third.Peers = []string{"tcp://third:1", "udp://new:443", "tcp://third:1"}
	env, err = proto.Sign(proto.DomainNotice, key(t, s, "operator"), third)
	if err != nil || !a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(a.PeersFile); err != nil || string(data) != "tcp://third:1\nudp://new:443\ntcp://old:11020\n" {
		t.Fatal(err, string(data))
	}
	a.Network = "other"
	if err := a.loadNotice(); err != nil || len(a.notice.Sources) > 0 || a.notice.Seq != third.Seq {
		t.Fatal(err, a.notice)
	}
	a.writePeers()
	if data, err := os.ReadFile(a.PeersFile); err != nil || len(data) != 0 {
		t.Fatal("остарели адреси", err)
	}
	if err := files.WriteJSON(filepath.Join(s.Dir, "notice.json"), c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignNotice(keys(s), nil); err == nil {
		t.Fatal("възстановеното копие връща стари източници")
	}
	_, restored, err := s.SignNotice(keys(s), newDoc.Sources)
	if err != nil || restored.Seq <= newDoc.Seq {
		t.Fatal("повторен номер след възстановяване", err)
	}
}

func TestNoticeRecovery(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	trust := a.state.Trust
	doc := proto.Notice{V: proto.Version, Network: "test", Seq: 7, Peers: []string{"tcp://old:123"}}
	env, err := proto.Sign(proto.DomainNotice, key(t, s, "operator"), doc)
	if err != nil || !a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal(err)
	}

	// Simulate an older binary saving only the fields it understands.
	if err := files.WriteJSON(a.path("state.json"), map[string]any{"v": 1, "trust": trust}); err != nil {
		t.Fatal(err)
	}
	restart := func(want uint64) {
		t.Helper()
		a = &Agent{Dir: a.Dir}
		if err := a.Load(); err != nil {
			t.Fatal(err)
		}
		if err := a.loadNotice(); err != nil || a.notice.Seq != want {
			t.Fatal(err, a.notice)
		}
	}
	restart(7)
	if err := os.Remove(filepath.Join(keys(s), "operator.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := files.EnsureKey(filepath.Join(keys(s), "operator.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateTrust(nil, keys(s), key(t, s, "recovery"), false); err != nil {
		t.Fatal(err)
	}
	enrollAgain := func(store testHub) {
		t.Helper()
		token, _, err := store.Invite("pc1", "test", keys(store), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		invite, err := proto.ParseInvite(token)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Enroll(context.Background(), invite); err != nil {
			t.Fatal(err)
		}
	}
	enrollAgain(s)
	restart(7)
	doc.Seq = 1
	env, err = proto.Sign(proto.DomainNotice, key(t, s, "operator"), doc)
	if err != nil || a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal("повторен номер след нова регистрация", err)
	}
	other, addr := setup(t)
	serve(t, other, addr)
	enrollAgain(other)
	restart(0)
	env, err = proto.Sign(proto.DomainNotice, key(t, other, "operator"), doc)
	if err != nil || !a.acceptCarriers([]proto.Carrier{{Notice: &env}}) {
		t.Fatal("новият ключ за възстановяване наследи брояча", err)
	}
}

func TestNoticePoll(t *testing.T) {
	s, addr := setup(t)
	serve(t, s, addr)
	a := enroll(t, s, "pc1")
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.work = make(chan struct{}, 1)
	a.wake = make(chan struct{}, 1)
	c, err := a.client(a.path("agent.key"), a.state.Trust, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNetwork([]string{"tcp://old:123"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignNotice(keys(s), nil); err != nil {
		t.Fatal(err)
	}
	// An old agent never sends notice_seq, even on a hub with a notice.
	var res proto.PollResponse
	ctx := context.Background()
	if err := post(ctx, c, addr, "/v1/poll", proto.PollRequest{V: proto.Version, TrustSeq: 1}, &res); err != nil || res.Carrier != nil {
		t.Fatal(err, res)
	}
	if err := a.poll(ctx, c, 0); err != nil || a.notice.Seq != 1 {
		t.Fatal(err, a.notice)
	}
	done := make(chan error, 1)
	go func() { done <- a.poll(ctx, c, 8) }()
	time.Sleep(200 * time.Millisecond)
	s.SetNetwork([]string{"tcp://new:123"})
	next, _, err := s.SignNotice(keys(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || a.notice.Seq != 2 {
			t.Fatal(err, a.notice)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("дългото изчакване продължава")
	}
	next.Notice.Sig[0] ^= 1
	if err := a.accept(proto.PollResponse{V: proto.Version, Carrier: &next}); err != nil || time.Until(a.retryNotice) <= 0 {
		t.Fatal(err)
	}
}

func TestOfflineFetch(t *testing.T) {
	s, _ := setup(t)
	a := &Agent{Dir: t.TempDir(), wake: make(chan struct{}, 1)}
	a.state.Trust, _ = s.SignedTrust(keys(s))
	s.SetNetwork([]string{"tcp://old:1"})
	old, _, err := s.SignNotice(keys(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetNetwork([]string{"tcp://new:2"})
	next, doc, err := s.SignNotice(keys(s), []string{"https://test/notice"})
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			close(started)
			<-release
			json.NewEncoder(w).Encode(old)
		} else {
			json.NewEncoder(w).Encode(next)
		}
	}))
	defer srv.Close()
	a.Notices = []string{srv.URL + "/old", srv.URL + "/new", srv.URL + "/old"}
	done := make(chan struct{})
	go func() { defer close(done); a.fetch(context.Background(), srv.Client()) }()
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		close(release)
		t.Fatal("източникът не получи заявка")
	}
	// A stalled source must not hold the state lock needed to complete a poll.
	err = a.accept(proto.PollResponse{V: proto.Version, Carrier: &old})
	close(release)
	<-done
	if err != nil {
		t.Fatal(err)
	}

	if a.notice.Seq != doc.Seq || !slices.Equal(a.sources(), []string{srv.URL + "/old", srv.URL + "/new", doc.Sources[0]}) {
		t.Fatal(a.notice, a.sources())
	}
}

func TestNoticeValidation(t *testing.T) {
	for _, p := range []string{"tcp://host:42", "ws://[::1]:90", "wss://host:2", "quic://host:12", "wg://a:1", "udp://x:1"} {
		if !proto.ValidPeer(p) {
			t.Error(p)
		}
	}
	for _, p := range []string{"ftp://host:1", "tcp://host", "tcp://host:65536", "tcp://user`host:2", "tcp://host:1\n--help", "tcp://host:2/"} {
		if proto.ValidPeer(p) {
			t.Error(p)
		}
	}
	for _, s := range []string{"https://host", "https://host/notice?", "https://host/notice#", "https://user`host/notice", "https://host//file", "http://host/file", "nostr+wss://host", "nostr+wss://host/" + strings.Repeat("A", 64)} {
		if proto.ValidSource(s) {
			t.Error(s)
		}
	}
	for _, n := range []proto.Notice{{V: 2, Seq: 1, Network: "a"}, {V: 1, Seq: 1, Network: "a", Peers: make([]string, 9)}, {V: 1, Seq: 1, Network: "a", Sources: make([]string, 9)}} {
		if n.Validate() == nil {
			t.Error(n)
		}
	}
}

// Only node A works. Neither a bad notice nor a later change of sources may lose it.
func TestNoticeFallback(t *testing.T) {
	s, _ := setup(t)
	a := &Agent{Dir: t.TempDir(), PeersFile: filepath.Join(t.TempDir(), "peers")}
	step := func(peer, source string) {
		t.Helper()
		if _, err := s.SetNetwork([]string{peer}); err != nil {
			t.Fatal(err)
		}
		c, _, err := s.SignNotice(keys(s), []string{source})
		if err != nil {
			t.Fatal(err)
		}
		if a.state.Trust, err = s.SignedTrust(keys(s)); err != nil {
			t.Fatal(err)
		}
		if !a.acceptCarriers([]proto.Carrier{c}) {
			t.Fatal("известието не е прието")
		}
	}
	step("tcp://a:11020", "https://test/1")
	step("tcp://b:11020", "https://test/1")
	step("tcp://b:11020", "https://test/2")
	if err := a.loadNotice(); err != nil {
		t.Fatal(err)
	}
	a.writePeers()
	if got, _ := os.ReadFile(a.PeersFile); string(got) != "tcp://b:11020\ntcp://a:11020\n" {
		t.Fatalf("%q", got)
	}
}
