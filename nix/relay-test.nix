# The hub and the machine have no open ports. They meet only on a relay.
{ self }:
{ lib, pkgs, ... }:
let
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  relay = {
    imports = [ self.nixosModules.relay ];
    services.nixagent-relay = {
      enable = true;
      networks = [ "nixagent-test" ];
    };
  };
in
{
  name = "nixagent-relay";
  nodes = {
    relay1 = relay;
    relay2 = relay;
    admin.environment.systemPackages = [ packages.hub ];
    pc1 = {
      imports = [ self.nixosModules.default ];
      environment.systemPackages = [ packages.easytier ];
      services.nixagent = {
        enable = true;
        interval = 5;
        connections = true;
        network = {
          enable = true;
          name = "nixagent-test";
          address = "10.199.0.2";
          secretFile = "/var/lib/network-secret";
          # The second relay is never part of this configuration.
          peers = [ "tcp://relay1:44556" ];
        };
      };
    };
  };
  testScript = ''
    import json

    start_all()
    for relay in [relay1, relay2]:
        relay.wait_for_open_port(44556)
        relay.wait_for_open_port(44557)
        assert relay.succeed("stat -L -c %a /var/lib/nixagent-relay/secret").strip() == "600"
        relay.succeed("systemctl start nixagent-relay-status")
        sample = json.loads(relay.succeed("cat /run/nixagent-relay/status.json"))
        assert 0 < sample["started"] <= sample["checked"] and sample["memory"] > 0
        assert relay.succeed("stat -c %a /run/nixagent-relay/status.json").strip() == "644"
    relay1.fail("${lib.getExe packages.relay} --network '*'")

    ctl = "NIXAGENT_DIR=/var/lib/hub NIXAGENT_KEYS=/root/keys nixagentctl "
    unit = "systemd-run --setenv=NIXAGENT_DIR=/var/lib/hub "
    admin.wait_for_unit("multi-user.target")
    admin.succeed(ctl + "init --addr 127.0.0.1:17443", ctl + "network --peers tcp://relay1:44556")
    # A fixed name, so that the machines could be built before the test.
    admin.succeed("sed -i 's/\"nixagent-[0-9a-f]*\"/\"nixagent-test\"/' /var/lib/hub/network.json", ctl + "known --accept >&2")
    admin.succeed(unit + "--unit=hub ${lib.getExe packages.hub} serve")
    admin.succeed(unit + "--unit=hub-network ${lib.getExe packages.hub} network-serve")
    admin.succeed(ctl + "pack pc1 --out /root/pc1")
    access = json.loads(admin.succeed("cat /root/pc1/nixagent-secret.json"))
    pc1.succeed(
        f"umask 077; printf %s {access['network-secret']} > /var/lib/network-secret",
        "systemctl restart nixagent-network",
    )
    pc1.wait_until_succeeds(f"echo {access['invite']} | nixagent enroll", timeout=180)

    relay1.succeed("systemctl start nixagent-relay-status")
    sample = json.loads(relay1.succeed("cat /run/nixagent-relay/status.json"))
    assert sample["tcp"] >= 2 and sample["wss"] == 0, sample

    def status():
        return json.loads(admin.succeed(ctl + "show pc1"))["status"]

    def returns():
        before = status()["seen"]
        retry(lambda _: status()["seen"] > before, timeout_seconds=180)

    admin.wait_until_succeeds(ctl + "list | grep -E '^pc1 .* да '", timeout=120)
    # Neither side can be reached directly.
    pc1.fail("timeout 5 bash -c '</dev/tcp/admin/11020'")

    with subtest("processes are shown only on request"):
        pc1.succeed("systemd-run --unit=busy -p User=nobody /bin/sh -c 'while :; do :; done'")
        out = admin.succeed(ctl + "top pc1 --once")
        print(out)
        assert "systemd" in out and "nixagent" in out, out
        # The command line of the busy process stays on the machine.
        assert "while" not in out and "nobody" in out, out
        pc1.succeed("systemctl stop busy")
        retry(lambda _: json.loads(admin.succeed(ctl + "show pc1"))["status"]["report"]["activity"] == "", timeout_seconds=60)

    with subtest("open ports name their service"):
        def named(_):
            found = json.loads(admin.succeed(ctl + "inventory pc1 --json"))["inventory"]["network"]["listeners"]
            return any(x["port"] == 17443 and x.get("service") == "nixagent-network.service" for x in found)

        admin.wait_until_succeeds(ctl + "inventory pc1 --json", timeout=120)
        retry(named, timeout_seconds=120)

    with subtest("connections are shown only when the machine allows it"):
        out = admin.succeed(ctl + "connections pc1 --once")
        print(out)
        assert "44556" in out and "nixagent-network.service" in out and "eth1" in out, out
        retry(lambda _: json.loads(admin.succeed(ctl + "show pc1"))["status"]["report"]["activity"] == "", timeout_seconds=60)

    with subtest("both sides return after a restart of the relay"):
        secret = relay1.succeed("cat /var/lib/nixagent-relay/secret")
        relay1.succeed("systemctl restart nixagent-relay")
        assert secret == relay1.succeed("cat /var/lib/nixagent-relay/secret")
        returns()

    with subtest("a machine learns about a new relay without an update"):
        system = pc1.succeed("readlink -f /run/current-system")
        admin.succeed(ctl + "network --peers tcp://relay1:44556,wss://relay2:44557", ctl + "notice")
        retry(lambda _: status().get("notice_seq") == 1, timeout_seconds=240)
        relay1.succeed("systemctl stop nixagent-relay")
        returns()
        returns()
        assert system == pc1.succeed("readlink -f /run/current-system")

    with subtest("a network that is not listed is refused"):
        pc1.succeed("systemd-run --unit=other --setenv=ET_NETWORK_SECRET=s ${lib.getExe packages.easytier} --network-name nixagent-other --secure-mode true --no-tun true --no-listener --rpc-portal 127.0.0.1:0 --peers tcp://relay2:44556")
        relay2.wait_until_succeeds("journalctl -u nixagent-relay -o cat | grep 'nixagent-other not in whitelist'", timeout=60)
  '';
}
