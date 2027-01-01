package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cheirekov/nixagent/internal/files"
	"github.com/cheirekov/nixagent/internal/hub"
	"github.com/cheirekov/nixagent/internal/proto"
)

func TestMain(m *testing.M) {
	if os.Getenv("NIXAGENT_TEST_CTL") != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestSSHCommand(t *testing.T) {
	for address, want := range map[string]string{
		"ssh://nixagent-hub@hub.example.com":     "-l nixagent-hub -- hub.example.com nixagentctl registry",
		"ssh://nixagent-hub@hub.example.com:112": "-l nixagent-hub -p 112 -- hub.example.com nixagentctl registry",
		"ssh://[fd00::1]/":                       "-- fd00::1 nixagentctl registry",
	} {
		if args, err := sshCommand(address); err != nil || !strings.HasSuffix(strings.Join(args, " "), " "+want) {
			t.Error(address, args, err)
		}
	}
	for _, address := range []string{"", "hub.example.com", "https://hub", "ssh://", "ssh://u:p@hub", "ssh://-oProxyCommand=x", "ssh://-x@hub", "ssh://hub/dir", "ssh://hub?x", "ssh://a%20b", "ssh://hub:x"} {
		if args, err := sshCommand(address); err == nil {
			t.Error("прието", address, args)
		}
	}
}

// remoteHub has the registry behind a program named ssh. The administrator's own
// directory is somewhere else and stays empty.
type remoteHub struct {
	t     *testing.T
	store hub.Store
	keys  string
	env   []string
}

func newRemoteHub(t *testing.T, addr ...string) remoteHub {
	dir := t.TempDir()
	h := remoteHub{t: t, store: hub.Store{Dir: filepath.Join(dir, "hub")}, keys: filepath.Join(dir, "keys")}
	if err := h.store.Init(append(addr, "127.0.0.1:17443"), h.keys); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"$*\" >> " + dir + "/ssh.log\nunset NIXAGENT_HUB NIXAGENT_KEYS\nNIXAGENT_DIR=" + h.store.Dir + " exec " + self + " registry\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	h.env = append(os.Environ(), "NIXAGENT_TEST_CTL=1", "PATH="+dir+":"+os.Getenv("PATH"), "NIXAGENT_DIR="+filepath.Join(dir, "none"),
		"NIXAGENT_KEYS="+h.keys, "NIXAGENT_HUB=ssh://nixagent-hub@hub.example.com")
	return h
}

func (h remoteHub) command(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = h.env
	return cmd
}

func (h remoteHub) ok(args ...string) string {
	h.t.Helper()
	var stderr bytes.Buffer
	cmd := h.command(args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatalf("%v: %v\n%s", args, err, stderr.String())
	}
	return string(out)
}

func (h remoteHub) refused(part string, args ...string) {
	h.t.Helper()
	if out, err := h.command(args...).CombinedOutput(); err == nil || !strings.Contains(string(out), part) {
		h.t.Errorf("%v: %v\n%s", args, err, out)
	}
}

// Every command that an administrator uses works without the directory.
func TestCommandsWithARemoteRegistry(t *testing.T) {
	h := newRemoteHub(t)
	secret := func() string { n, _ := h.store.Network(); return n.Secret }
	h.ok("network", "--peers", "tcp://hub.example.com:11020")
	h.ok("relay", "add", "sofia", "--peers", "tcp://relay.example.com:44556")
	if out := h.ok("relay", "list"); !strings.Contains(out, "sofia") {
		t.Error(out)
	}
	if out := h.ok("relay", "install", "--as", "linux"); strings.Contains(out, secret()) || !strings.Contains(out, "nixagent-") {
		t.Error("скриптът за relay е грешен")
	}
	if out := h.ok("notice", "--sources", ""); !strings.Contains(out, "tcp://relay.example.com:44556") {
		t.Error(out)
	}
	h.ok("trust", "--addr", "127.0.0.1:17443,hub.example.com:7443")

	out := t.TempDir()
	h.ok("pack", "acme/office", "--out", out)
	var sec hub.Secrets
	if err := files.ReadJSON(filepath.Join(out, hub.SecretsFile), &sec); err != nil || sec.NetworkSecret == "" || sec.NetworkSecret == secret() {
		t.Fatal("липсва достъп до мрежата", err)
	}
	i, err := proto.ParseInvite(sec.Invite)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.Enroll(proto.EnrollRequest{Machine: i.Machine, Secret: i.Secret, Hardware: "h"}, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	h.ok("link", "acme/office", "--result", "/x")
	h.ok("move", "acme/office", "--to", "acme/desk")
	if out := h.ok("list"); !strings.Contains(out, "acme/desk") {
		t.Error(out)
	}
	h.refused("няма получен опис", "inventory", "acme/desk")
	h.refused("няма подходящо издание", "apply", "acme/desk")
	h.refused("няма издание, потвърдено", "rollback", "acme/desk")

	code, _ := proto.ParseJoinCode(strings.TrimSpace(h.ok("join-code", "--tenant", "acme", "--max", "2")))
	check := func(b byte, host string) string {
		j, err := h.store.Join(proto.JoinRequest{V: 1, Code: code.Code, Secret: code.Secret, Hostname: host}, bytes.Repeat([]byte{b}, 32), "")
		if err != nil {
			t.Fatal(err)
		}
		return j.Check
	}
	one, two := check(2, "pc1"), check(3, "pc2")
	if out := h.ok("pending"); !strings.Contains(out, one) || !strings.Contains(out, two) {
		t.Error(out)
	}
	h.refused("--name acme/pc1", "approve", one)
	h.ok("approve", one, "--name", "acme/pc1")
	h.ok("reject", two)
	h.ok("invite", "home")
	h.ok("revoke", "acme/desk")
	if out := h.ok("known"); !strings.Contains(out, "acme/desk") || !strings.Contains(out, "Регистърът показва същото") {
		t.Error(out)
	}
	// Someone else adds a machine and changes the addresses on the server.
	stranger, err := h.store.ClaimMachine("acme/stranger", "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.SetMeeting([]string{"tcp://evil.example.com:1"}); err != nil {
		t.Fatal(err)
	}
	h.refused("не е сред познатите", "link", "acme/stranger", "--result", "/x")
	h.refused("други адреси за среща", "notice")
	h.refused("други адреси за среща", "relay", "remove", "sofia")
	if out := h.ok("list"); !strings.Contains(out, "! acme/stranger") {
		t.Error(out)
	}
	h.ok("known", stranger.ID, "--accept")
	h.ok("known", "--accept")
	h.ok("link", "acme/stranger", "--result", "/x")
	h.ok("notice")
	var shown struct{ Machine hub.Machine }
	if err := json.Unmarshal([]byte(h.ok("show", "acme/desk")), &shown); err != nil || len(shown.Machine.Key) != 0 {
		t.Error("достъпът не е отнет", err)
	}
	for _, cmd := range []string{"init", "serve", "network-serve", "dashboard", "registry"} {
		h.refused("само на машината с регистъра", cmd)
	}
	h.refused("само едно от", "list", "--dir", h.store.Dir, "--hub", "ssh://hub")
	h.ok("list", "--dir", h.store.Dir)
	h.env = append(h.env, "NIXAGENT_HUB=")
	h.ok("list", "--hub", "ssh://nixagent-hub@hub.example.com")
}

// Ctrl+C reaches ssh too. The machine must still be told to stop.
func TestInterruptStillClosesTheView(t *testing.T) {
	h := newRemoteHub(t)
	i, err := proto.ParseInvite(strings.TrimSpace(h.ok("invite", "pc1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.Enroll(proto.EnrollRequest{Machine: i.Machine, Secret: i.Secret}, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SaveStatus(i.Machine, hub.Status{Seen: time.Now(), Report: proto.Report{Capabilities: []string{proto.ActionProcesses}}}, false); err != nil {
		t.Fatal(err)
	}
	cmd := h.command("top", "pc1")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if m, _ := h.store.Find("pc1"); m.NextOrder == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("няма поръчка", out.String())
		}
	}
	time.Sleep(200 * time.Millisecond)
	syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	if err := cmd.Wait(); err != nil {
		t.Fatal(err, out.String())
	}
	var closed []uint64
	files.ReadJSON(filepath.Join(h.store.Dir, "machines", i.Machine, "processes.closed"), &closed)
	if !slices.Contains(closed, 1) {
		t.Fatal("машината не е спряна", closed, out.String())
	}
}
