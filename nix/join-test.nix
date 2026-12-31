# Two companies have a computer named office. Both wait on one relay until the
# administrator approves them. The laptop holds the keys and reaches the registry
# only through SSH with a forced command.
{ self }:
{ lib, pkgs, ... }:
let
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  office = {
    imports = [ self.nixosModules.default ];
    networking.hostName = lib.mkForce "office";
    services.nixagent = {
      enable = true;
      interval = 5;
      joinFile = "/var/lib/nixagent-join-code";
      network = {
        enable = true;
        name = "nixagent-test";
        peers = [ "tcp://relay:44556" ];
      };
    };
  };
in
{
  name = "nixagent-join";
  nodes = {
    relay = {
      imports = [ self.nixosModules.relay ];
      services.nixagent-relay = {
        enable = true;
        networks = [ "nixagent-test" ];
      };
    };
    admin = {
      environment.systemPackages = [ packages.hub ];
      services.openssh.enable = true;
      users.groups.nixagent-hub = { };
      users.users.nixagent-hub = {
        isSystemUser = true;
        group = "nixagent-hub";
        useDefaultShell = true;
      };
    };
    laptop.environment.systemPackages = [ packages.hub ];
    first = office;
    second = office;
  };
  testScript = ''
    import json

    start_all()
    local = "NIXAGENT_DIR=/var/lib/hub NIXAGENT_KEYS=/root/keys nixagentctl "
    ctl = "NIXAGENT_HUB=ssh://nixagent-hub@admin NIXAGENT_KEYS=/root/keys nixagentctl "
    unit = "systemd-run --uid=nixagent-hub --setenv=NIXAGENT_DIR=/var/lib/hub "
    relay.wait_for_open_port(44556)
    admin.wait_for_unit("multi-user.target")
    admin.succeed(local + "init --addr 127.0.0.1:17443")

    # The keys leave the machine with the registry.
    laptop.wait_for_unit("multi-user.target")
    laptop.succeed("mkdir -m 700 -p /root/.ssh /root/keys", 'ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519')
    for name in admin.succeed("ls /root/keys").split():
        laptop.succeed(f"umask 077; echo '{admin.succeed(f'base64 -w0 /root/keys/{name}')}' | base64 -d > /root/keys/{name}")
    pub = laptop.succeed("cat /root/.ssh/id_ed25519.pub").strip()
    admin.succeed(
        "rm -r /root/keys",
        "chown -R nixagent-hub:nixagent-hub /var/lib/hub",
        "mkdir -p /etc/ssh/authorized_keys.d",
        f"echo 'restrict,command=\"NIXAGENT_DIR=/var/lib/hub nixagentctl registry\" {pub}' > /etc/ssh/authorized_keys.d/nixagent-hub",
        "chmod 644 /etc/ssh/authorized_keys.d/nixagent-hub",
    )
    admin.wait_for_unit("sshd.service")
    laptop.succeed("ssh-keyscan admin > /root/.ssh/known_hosts")

    with subtest("the login gives the registry and nothing else"):
        out = laptop.succeed("echo '{\"action\":\"exec\"}' | ssh nixagent-hub@admin cat /var/lib/hub/hub.key")
        assert "error" in out and len(out.splitlines()) == 1, out
        laptop.fail(ctl + "serve")

    laptop.succeed(ctl + "network --peers tcp://relay:44556")
    admin.succeed("sed -i 's/\"nixagent-[0-9a-f]*\"/\"nixagent-test\"/' /var/lib/hub/network.json")
    # The laptop did not make this change, so nothing is signed before a person accepts it.
    laptop.fail(ctl + "join-code --tenant acme")
    laptop.succeed(ctl + "known --accept")
    codes = {t: laptop.succeed(ctl + f"join-code --tenant {t}").strip() for t in ["acme", "globex"]}
    admin.succeed(unit + "--unit=hub ${lib.getExe packages.hub} serve")
    admin.succeed(unit + "--unit=hub-network ${lib.getExe packages.hub} network-serve")

    offices = {"acme": first, "globex": second}
    for tenant, machine in offices.items():
        # Waiting for a code or an approval does not hold back the boot.
        machine.wait_for_unit("multi-user.target")
        machine.succeed(
            f"umask 077; echo {codes[tenant]} > /var/lib/nixagent-join-code",
            "systemctl restart nixagent-join",
        )

    def waiting():
        return json.loads(laptop.succeed(ctl + "pending --json"))

    retry(lambda _: len(waiting()) == 2, timeout_seconds=180)
    print(laptop.succeed(ctl + "pending"))
    assert json.loads(laptop.succeed(ctl + "list --json")) == []
    for j in waiting():
        assert j["hostname"] == "office"
        # The same code is on the screen of the right machine.
        offices[j["tenant"]].succeed(f"journalctl -u nixagent-join -o cat | grep {j['check']}")
        # Only the registry says which client the code was for, so a person confirms it.
        laptop.fail(ctl + f"approve {j['check']}")
        laptop.succeed(ctl + f"approve {j['check']} --name {j['tenant']}/office")

    for tenant in offices:
        laptop.wait_until_succeeds(ctl + f"list | grep -E '^{tenant}/office .* да '", timeout=240)
    print(laptop.succeed(ctl + "list"))
    laptop.fail(ctl + "show office")
    ids = {json.loads(laptop.succeed(ctl + f"show {t}/office"))["machine"]["id"] for t in offices}
    assert len(ids) == 2

    with subtest("each machine has its own network access"):
        for machine in offices.values():
            assert machine.succeed("stat -c '%U %a' /var/lib/nixagent-access/access").strip() == "root 600"
            machine.fail("runuser -u nixagent -- cat /var/lib/nixagent-access/access")
        address = {m.succeed("sed -n 2p /var/lib/nixagent-access/access").strip() for m in offices.values()}
        assert address == {"10.199.0.2", "10.199.0.3"}, address

    with subtest("the inventory comes from the sandboxed agent"):
        def inventory():
            return json.loads(laptop.succeed(ctl + "inventory acme/office --json"))["inventory"]

        laptop.wait_until_succeeds(ctl + "inventory acme/office --json", timeout=120)
        retry(lambda _: inventory()["network"]["meeting"] == ["tcp://relay:44556"], timeout_seconds=120)
        try:
            retry(lambda _: not inventory()["unavailable"], timeout_seconds=240)
        finally:
            print(first.succeed("journalctl -u nixagent -o cat | tail -20"))
        i = inventory()
        assert not i["unavailable"], i["unavailable"]
        assert any(a.startswith("192.168.1.") for n in i["network"]["interfaces"] for a in n["addrs"]), i["network"]
        assert any(x["name"] == "nixagent.service" and x["active"] == "active" for x in i["services"])
        assert any(p["name"] == "nixagent" for p in i["packages"])
        secret = first.succeed("sed -n 3p /var/lib/nixagent-access/access").strip()
        assert secret not in json.dumps(i)

    with subtest("an interruption before root saved its keys is finished"):
        answer = next(
            j
            for j in map(json.loads, admin.succeed("for f in /var/lib/hub/joins/*.json; do tr -d '\n' < $f; echo; done").splitlines())
            if j["tenant"] == "globex"
        )
        kept = {"code": answer["code"], "response": {"v": 1, "state": "approved"} | {k: answer[k] for k in ["invite", "address", "credential"]}}
        second.succeed(
            "rm /var/lib/nixagent-executor/state.json",
            f"umask 077; echo '{json.dumps(kept)}' > /var/lib/nixagent-executor/join.json",
            "systemctl start nixagent-join",
        )
        second.wait_until_succeeds("test -e /var/lib/nixagent-executor/state.json", timeout=60)
        second.succeed("test ! -e /var/lib/nixagent-executor/join.json", "systemctl is-active nixagent")
        assert waiting() == []

    with subtest("processes on request, also from the other machine"):
        assert "nixagent" in laptop.succeed(ctl + "top acme/office --once")

    with subtest("a restart does not ask again"):
        first.shutdown()
        first.start()
        first.wait_for_unit("nixagent.service")
        first.fail("systemctl is-active nixagent-join")
        seen = json.loads(laptop.succeed(ctl + "show acme/office"))["status"]["seen"]
        retry(lambda _: json.loads(laptop.succeed(ctl + "show acme/office"))["status"]["seen"] > seen, timeout_seconds=180)
        assert waiting() == []
  '';
}
