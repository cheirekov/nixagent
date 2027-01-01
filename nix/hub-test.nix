# The registry lives on a server that is always on. The administrator's laptop
# holds the signing keys and is switched off most of the time.
{ self }:
{ lib, pkgs, ... }:
let
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
in
{
  name = "nixagent-hub";
  nodes = {
    hub = {
      imports = [ self.nixosModules.hub ];
      environment.systemPackages = [ pkgs.jq ];
      services.openssh.enable = true;
      services.nixagent-hub = {
        enable = true;
        authorizedKeys = [ keys.snakeOilPublicKey ];
        # The machines meet at the hub itself.
        network = {
          enable = true;
          openFirewall = true;
        };
      };
      # Another key for the server itself, only to copy the registry. Here it also
      # reaches the hub's user without any restriction of its own.
      users.users.root.openssh.authorizedKeys.keys = [ keys.snakeOilEd25519PublicKey ];
      users.users.nixagent-hub.openssh.authorizedKeys.keys = [ keys.snakeOilEd25519PublicKey ];
    };
    laptop.environment.systemPackages = [ packages.hub ];
    office = {
      imports = [ self.nixosModules.default ];
      services.nixagent = {
        enable = true;
        interval = 5;
        joinFile = "/var/lib/nixagent-join-code";
        network = {
          enable = true;
          name = "nixagent-test";
          peers = [ "tcp://hub:11020" ];
        };
      };
    };
  };
  testScript = ''
    import json
    import time

    start_all()
    data = "/var/lib/nixagent-hub"
    ctl = "NIXAGENT_HUB=ssh://nixagent-hub@hub nixagentctl "
    for m in [hub, laptop, office]:
        m.wait_for_unit("multi-user.target")
    hub.wait_for_unit("sshd.service")

    with subtest("without a registry the services wait and nothing has failed"):
        hub.fail("systemctl is-active nixagent-hub", "systemctl is-active nixagent-hub-network")
        hub.fail("systemctl is-failed nixagent-hub", "systemctl is-failed nixagent-hub-network")

    laptop.succeed(
        "mkdir -m 700 -p /root/.ssh",
        "install -m 600 ${keys.snakeOilPrivateKey} /root/.ssh/id_ecdsa",
        "install -m 600 ${keys.snakeOilEd25519PrivateKey} /root/.ssh/server",
        "ssh-keyscan hub > /root/.ssh/known_hosts",
        "printf '%s\\n' 'Host server' 'HostName hub' 'User root' 'IdentityFile /root/.ssh/server' 'IdentitiesOnly yes' > /root/.ssh/config",
        "nixagentctl init --addr 127.0.0.1:17443",
        "nixagentctl network --peers tcp://hub:11020",
        # A fixed name, so that the machine could be built before the test.
        "sed -i 's/\"nixagent-[0-9a-f]*\"/\"nixagent-test\"/' /root/.local/share/nixagent/network.json",
        "nixagentctl known --accept",
    )
    with subtest("only the registry is copied"):
        move = "bash ${../scripts/move-registry.sh} "
        laptop.succeed(move + "to server")
        laptop.fail("test -e /root/.local/share/nixagent")
        # A signing key among the data stops the hub instead of staying unnoticed.
        hub.succeed(f"touch {data}/operator.key")
        hub.fail("systemctl start nixagent-hub")
        hub.fail("systemctl start nixagent-hub-network")
        hub.succeed(f"rm {data}/operator.key", "systemctl start nixagent-hub nixagent-hub-network")
        # A registry in use is never copied or replaced.
        laptop.succeed("cp -a /root/.local/share/nixagent.moved-* /root/.local/share/nixagent")
        laptop.fail(move + "to server", move + "back server")
        laptop.succeed("rm -r /root/.local/share/nixagent")
        hub.wait_for_open_port(7443)
        hub.wait_for_open_port(11020)
        for unit in ["nixagent-hub", "nixagent-hub-network"]:
            pid = hub.succeed(f"systemctl show -P MainPID {unit}").strip()
            assert hub.succeed(f"stat -c %U /proc/{pid}").strip() == "nixagent-hub"

    def no_signing_keys():
        # Every key file is one line of base64, whatever its name is.
        assert hub.succeed(f"grep -rlxE '[A-Za-z0-9+/]{{43}}=' {data}").split() == [f"{data}/hub.key"]
        assert len(laptop.succeed("grep -lxE '[A-Za-z0-9+/]{43}=' /root/.local/share/nixagent-keys/*.key").split()) == 3
        assert hub.succeed(f"find {data} ! -user nixagent-hub") == ""
        assert hub.succeed(f"find {data} -perm /077") == ""

    no_signing_keys()

    with subtest("SSH gives the registry and nothing else"):
        def attempt(arguments, user="nixagent-hub", text="", key="id_ecdsa"):
            status, out = laptop.execute(
                f"printf '{text}' | timeout 20 ssh -i /root/.ssh/{key} -o IdentitiesOnly=yes -o BatchMode=yes {arguments.replace('HUB', user + '@hub')} 2>&1"
            )
            print(status, out)
            return status, out

        hello = '{"action":"hello"}' + chr(92) + "n"
        # Whatever command or subsystem is asked for, the registry answers.
        for key in ["id_ecdsa", "server"]:
            for asked in ["HUB", "HUB 'touch /tmp/escaped'", "HUB 'x; touch /tmp/escaped'", "-s HUB sftp"]:
                status, out = attempt(asked, text=hello, key=key)
                assert status == 0 and '"v":1' in out, (key, asked)
            status, out = attempt("-tt HUB 'touch /tmp/escaped'", text=hello, key=key)
            assert status == 255 and "PTY allocation request failed" in out
            status, out = attempt(f"HUB cat {data}/hub.key", text=hello.replace("hello", "exec"), key=key)
            assert status == 0 and '"error"' in out and len(out.splitlines()) == 1

            # Root may forward, so the refusal comes from the rules for this user.
            forward = "-W 127.0.0.1:22 HUB"
            assert "SSH-2.0" in attempt(forward, user="root", key="server")[1]
            status, out = attempt(forward, key=key)
            assert status == 255 and "SSH-2.0" not in out
            back = "-o ExitOnForwardFailure=yes -R 7999:127.0.0.1:22 HUB"
            assert attempt(back + " true", user="root", key="server")[0] == 0
            assert attempt(back, key=key)[0] == 255
        hub.fail("test -e /tmp/escaped")
        laptop.succeed("ssh-keygen -q -t ed25519 -N \"\" -f /root/.ssh/stranger")
        for refused in ["HUB", "-o PubkeyAuthentication=no HUB"]:
            status, out = attempt(refused, key="stranger")
            assert status == 255 and "Permission denied" in out

    code = laptop.succeed(ctl + "join-code --tenant acme").strip()
    # Unlike succeed, this does not write the code into the log of the test.
    assert office.execute(f"umask 077; echo {code} > /var/lib/nixagent-join-code && systemctl restart nixagent-join")[0] == 0

    def waiting():
        return json.loads(laptop.succeed(ctl + "pending --json"))

    retry(lambda _: len(waiting()) == 1, timeout_seconds=180)
    laptop.succeed(ctl + f"approve {waiting()[0]['check']} --name acme/office")
    laptop.wait_until_succeeds(ctl + "list | grep -E '^acme/office .* да '", timeout=240)
    machine = json.loads(laptop.succeed(ctl + "show acme/office"))["machine"]["id"]
    record = f"{data}/machines/{machine}"

    def seen():
        return hub.succeed(f"jq -r .seen {record}/status.json").strip()

    def reports():
        before = seen()
        retry(lambda _: seen() > before, timeout_seconds=180)

    with subtest("the dashboard opens on the server"):
        hub.succeed(f"curl -sSf -c /tmp/cookies \"$(runuser -u nixagent-hub -- nixagentctl dashboard --dir {data})\"")
        page = hub.succeed("curl -sSf -b /tmp/cookies http://127.0.0.1:7480/")
        assert "office" in page, page

    with subtest("reports go on while the laptop is off"):
        laptop.shutdown()
        reports()
        reports()

    with subtest("a restart keeps the registry, still without the laptop"):
        def kept():
            files = ["hub.key", "trust.json", "network.json", "network-credentials.json", f"machines/{machine}/machine.json"]
            return hub.succeed("cd " + data + " && sha256sum " + " ".join(files))

        def history():
            return int(hub.succeed(f"cat {record}/history* | wc -l"))

        hub.wait_until_succeeds(f"test -s {record}/history.jsonl", timeout=60)
        before, samples = kept(), history()
        hub.succeed("systemctl restart nixagent-hub nixagent-hub-network")
        reports()
        # The network stops cleanly and does not count as failed.
        hub.succeed("systemctl stop nixagent-hub-network")
        hub.fail("systemctl is-failed nixagent-hub-network")
        hub.shutdown()
        hub.start()
        hub.wait_for_unit("nixagent-hub.service")
        hub.wait_for_unit("nixagent-hub-network.service")
        reports()
        assert kept() == before
        retry(lambda _: history() > samples, timeout_seconds=60)

    with subtest("the laptop returns and its commands work"):
        laptop.start()
        laptop.wait_for_unit("multi-user.target")
        laptop.wait_until_succeeds(ctl + "list | grep -E '^acme/office .* да '", timeout=120)
        assert "nixagent" in laptop.succeed(ctl + "top acme/office --once")
        # A signed order reaches the machine and its answer comes back.
        assert "source" in laptop.succeed(ctl + "config acme/office --wait 2m")
        laptop.succeed(ctl + "join-code --tenant globex")
        no_signing_keys()
        laptop.succeed(ctl + "revoke acme/office")
        # The server forgets a revoked key within three seconds.
        time.sleep(5)
        before = seen()
        time.sleep(20)
        assert seen() == before

    with subtest("the registry returns to the laptop with all that is new"):
        hub.succeed("systemctl stop nixagent-hub nixagent-hub-network")
        last = json.loads(hub.succeed(f"runuser -u nixagent-hub -- nixagentctl show {machine} --dir {data} --keys /nonexistent"))
        laptop.succeed(move + "back server")
        here = json.loads(laptop.succeed(f"nixagentctl show {machine}"))
        assert here["results"] == last["results"] and len(here["results"]) > 0
        assert here["machine"]["next_order"] == last["machine"]["next_order"] > 1
        laptop.succeed("nixagentctl join-code --tenant acme > /dev/null")
        # What stayed on the server cannot start by itself.
        hub.succeed("systemctl start nixagent-hub")
        hub.fail("systemctl is-active nixagent-hub")
  '';
}
