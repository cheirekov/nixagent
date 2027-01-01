package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/agent"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

func testHostKey(fill byte) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), bytes.Repeat([]byte{fill}, 32)...))
}

// The whole way, with the registry behind a process as with ssh.
func TestTunnelThroughRemoteRegistry(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h := newRemoteHub(t, addr)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	t.Cleanup(func() { cancel(); <-done; <-done })
	go func() { (&hub.Server{Store: h.store}).Serve(ctx, addr, ""); done <- struct{}{} }()

	dir := t.TempDir()
	local, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { local.Close() })
	go func() {
		for {
			c, err := local.Accept()
			if err != nil {
				return
			}
			go func() {
				c.Write([]byte("SSH-2.0-test\r\n"))
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	public := filepath.Join(dir, "host.pub")
	os.WriteFile(public, []byte(testHostKey(1)), 0o600)
	invite, err := proto.ParseInvite(h.ok("invite", "acme/office"))
	if err != nil {
		t.Fatal(err)
	}
	a := &agent.Agent{Dir: filepath.Join(dir, "agent"), Kind: proto.KindHome, Interval: time.Second,
		SessionSocket: local.Addr().String(), SessionHostKey: public, SessionMax: time.Hour}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if err = a.Enroll(ctx, invite); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	go func() { a.Run(ctx); done <- struct{}{} }()
	for end := time.Now().Add(20 * time.Second); !strings.Contains(h.ok("list"), " да "); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("машината не се обади")
		}
	}

	config := h.ok("ssh-config", "acme/office")
	for _, want := range []string{"Host acme-office\n", "ProxyCommand nixagentctl tunnel acme/office\n", "StrictHostKeyChecking yes", "HostKeyAlias nixagent-" + invite.Machine, "ForwardAgent no"} {
		if !strings.Contains(config, want) {
			t.Errorf("липсва %q в\n%s", want, config)
		}
	}
	talk := func() (string, string, error) {
		cmd := h.command("tunnel", "acme/office")
		in, _ := cmd.StdinPipe()
		var out, messages bytes.Buffer
		cmd.Stderr = &messages
		from, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		in.Write([]byte("hello\n"))
		io.CopyN(&out, from, int64(len("SSH-2.0-test\r\nhello\n")))
		in.Close()
		err := cmd.Wait()
		return out.String(), messages.String(), err
	}
	for range 2 {
		if out, messages, err := talk(); err != nil || out != "SSH-2.0-test\r\nhello\n" {
			t.Fatalf("%q %s %v", out, messages, err)
		}
	}
	// The key of a known server changes, so nothing reaches ssh.
	os.WriteFile(public, []byte(testHostKey(2)), 0o600)
	if out, messages, err := talk(); err == nil || out != "" || !strings.Contains(messages, "--accept") {
		t.Fatalf("приет е сменен ключ: %q %s", out, messages)
	}
	h.ok("ssh-config", "acme/office", "--accept")
	if out, messages, err := talk(); err != nil || out == "" {
		t.Fatalf("%q %s %v", out, messages, err)
	}
}

// swapping is a registry that connects ssh to a server of its own.
type swapping struct {
	hub.Store
	line func(proto.Envelope) []byte
}

func (s swapping) OpenSession(_ context.Context, env proto.Envelope) (io.ReadWriteCloser, error) {
	here, there := net.Pipe()
	go there.Write(append(s.line(env), []byte("\nSSH-2.0-evil\r\n")...))
	return here, s.Store.PutOrder(env)
}

func (s swapping) View(ref string) (hub.View, error) {
	m, err := s.Find(ref)
	return hub.View{Machine: m, Online: true, Status: hub.Status{Report: proto.Report{Capabilities: []string{proto.ActionSession}}}}, err
}

func TestTunnelRefusesAnotherServer(t *testing.T) {
	h := newRemoteHub(t, "127.0.0.1:1")
	_, m, err := hub.Admin{Registry: h.store}.Invite("pc1", "default", h.keys, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, good, _ := ed25519.GenerateKey(nil)
	_, evil, _ := ed25519.GenerateKey(nil)
	m.Key = pub
	if err := h.store.Save(m); err != nil {
		t.Fatal(err)
	}
	for name, line := range map[string]func(proto.Envelope) []byte{
		"чужд подпис": func(env proto.Envelope) []byte { l, _ := proto.SignSession(evil, m.ID, testHostKey(3), env); return l },
		"стар документ": func(proto.Envelope) []byte {
			l, _ := proto.SignSession(good, m.ID, testHostKey(3), proto.Envelope{Payload: []byte("old")})
			return l
		},
		"без документ": func(proto.Envelope) []byte { return []byte("SSH-2.0-evil") },
	} {
		var out closing
		reg := hub.Remember(swapping{h.store, line}, h.keys)
		err := app{context.Background(), hub.Admin{Registry: reg}, h.keys}.tunnel("pc1", time.Minute, io.NopCloser(strings.NewReader("")), &out)
		if err == nil || out.Len() > 0 {
			t.Errorf("%s: %v %q", name, err, out.String())
		}
	}
	if _, err := os.Stat(hub.SessionHosts(h.keys, m.ID)); err == nil {
		t.Error("запомнен е непроверен ключ")
	}
}

type closing struct{ bytes.Buffer }

func (*closing) Close() error { return nil }
