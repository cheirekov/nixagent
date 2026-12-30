# Two companies have a computer named office. Both wait on one relay until the
# administrator approves them.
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
    admin.environment.systemPackages = [ packages.hub ];
    first = office;
    second = office;
  };
  testScript = ''
    import json

    start_all()
    ctl = "NIXAGENT_DIR=/var/lib/hub NIXAGENT_KEYS=/root/keys nixagentctl "
    unit = "systemd-run --setenv=NIXAGENT_DIR=/var/lib/hub "
    relay.wait_for_open_port(44556)
    admin.wait_for_unit("multi-user.target")
    admin.succeed(ctl + "init --addr 127.0.0.1:17443", ctl + "network --peers tcp://relay:44556")
    admin.succeed("sed -i 's/\"nixagent-[0-9a-f]*\"/\"nixagent-test\"/' /var/lib/hub/network.json")
    codes = {t: admin.succeed(ctl + f"join-code --tenant {t}").strip() for t in ["acme", "globex"]}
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
        return json.loads(admin.succeed(ctl + "pending --json"))

    retry(lambda _: len(waiting()) == 2, timeout_seconds=180)
    print(admin.succeed(ctl + "pending"))
    assert json.loads(admin.succeed(ctl + "list --json")) == []
    for j in waiting():
        assert j["hostname"] == "office"
        # The same code is on the screen of the right machine.
        offices[j["tenant"]].succeed(f"journalctl -u nixagent-join -o cat | grep {j['check']}")
        admin.succeed(ctl + f"approve {j['check']}")

    for tenant in offices:
        admin.wait_until_succeeds(ctl + f"list | grep -E '^{tenant}/office .* да '", timeout=240)
    print(admin.succeed(ctl + "list"))
    admin.fail(ctl + "show office")
    ids = {json.loads(admin.succeed(ctl + f"show {t}/office"))["machine"]["id"] for t in offices}
    assert len(ids) == 2

    with subtest("each machine has its own network access"):
        for machine in offices.values():
            assert machine.succeed("stat -c '%U %a' /var/lib/nixagent-access/access").strip() == "root 600"
            machine.fail("runuser -u nixagent -- cat /var/lib/nixagent-access/access")
        address = {m.succeed("sed -n 2p /var/lib/nixagent-access/access").strip() for m in offices.values()}
        assert address == {"10.199.0.2", "10.199.0.3"}, address

    with subtest("the inventory comes from the sandboxed agent"):
        def inventory():
            return json.loads(admin.succeed(ctl + "inventory acme/office --json"))["inventory"]

        admin.wait_until_succeeds(ctl + "inventory acme/office --json", timeout=120)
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

    with subtest("a restart does not ask again"):
        first.shutdown()
        first.start()
        first.wait_for_unit("nixagent.service")
        first.fail("systemctl is-active nixagent-join")
        seen = json.loads(admin.succeed(ctl + "show acme/office"))["status"]["seen"]
        retry(lambda _: json.loads(admin.succeed(ctl + "show acme/office"))["status"]["seen"] > seen, timeout_seconds=180)
        assert waiting() == []
  '';
}
