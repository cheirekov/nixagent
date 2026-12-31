package main

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestRelayInstall(t *testing.T) {
	for _, format := range []string{"nixos", "nix", "linux", "systemd", "docker"} {
		t.Run(format, func(t *testing.T) {
			text, err := relayInstall(format, []string{"nixagent-test", "acme-net"}, "meet.example.com", 1)
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range []string{"nixagent-test", "acme-net", "44556", "44557", "nixagentctl relay add relay1 --peers tcp://meet.example.com:44556,wss://meet.example.com:44557", "nixagentctl notice"} {
				if !strings.Contains(text, part) {
					t.Fatalf("missing %s", part)
				}
			}
			for _, part := range []string{"@LIST@", "@LINES@", "@FLAKE@", "@ID@", "@FLAGS@", "@NIX@", "@HOST@", "--relay-network-whitelist *", "--rpc-portal-whitelist 127.0.0.1"} {
				if strings.Contains(text, part) {
					t.Fatalf("unexpected %s", part)
				}
			}
			if strings.Contains(text, `\\n`) {
				t.Fatal("double escaped shell newline")
			}
			if format == "nixos" {
				return
			}
			cmd := exec.Command("bash", "-n")
			cmd.Stdin = strings.NewReader(text)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			if format == "docker" || format == "systemd" {
				for _, part := range []string{"--relay-network-whitelist \"$", "--rpc-portal-whitelist 192.0.2.1/32", "--secure-mode true", "--tcp-whitelist 1 --udp-whitelist 1"} {
					if !strings.Contains(text, part) {
						t.Fatalf("missing %s", part)
					}
				}
			}
		})
	}
	if _, err := relayInstall("docker", []string{"one", "one"}, "good.example", 1); err == nil {
		t.Fatal("repeated network")
	}
	for _, name := range []string{"", "*", "x y", "abc;id", "a\nb", "$(id)", strings.Repeat("a", 41)} {
		if _, err := relayInstall("docker", []string{"nixagent-test", name}, "good.example", 1); err == nil {
			t.Fatal("bad network")
		}
		if _, err := relayInstall("systemd", []string{"nixagent-test"}, name+";", 1); err == nil {
			t.Fatal("bad host")
		}
	}
}

func TestRelayReleaseHashes(t *testing.T) {
	src, err := os.ReadFile("../../nix/easytier.nix")
	if os.IsNotExist(err) {
		t.Skip("package source includes Go files only")
	}
	if err != nil {
		t.Fatal(err)
	}
	hashes := regexp.MustCompile(`sha256-([a-zA-Z0-9+/=]+)`).FindAllSubmatch(src, -1)
	if len(hashes) != 2 {
		t.Fatal("check supported relay architectures")
	}
	for _, h := range hashes {
		b, err := base64.StdEncoding.DecodeString(string(h[1]))
		if err != nil || !strings.Contains(downloadRelay, hex.EncodeToString(b)) {
			t.Fatal("installer hash differs from flake")
		}
	}
	if !strings.Contains(relayImage, "@sha256:") || !strings.Contains(downloadRelay, "sha256sum -c -") {
		t.Fatal("release verification missing")
	}
}

func TestNixRelayBootUsesBuildLink(t *testing.T) {
	script, err := relayInstall("nix", []string{"nixagent-test", "acme-net"}, "meet.example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "--out-link /opt/nixagent-relay") || !strings.Contains(script, "ExecStart=/opt/nixagent-relay/bin/nixagent-relay --network nixagent-test --network acme-net\n") {
		t.Fatal("service must run the pinned build output on every boot")
	}
}
