# A support session from the administrator's laptop to a client's machine, through
# the hub and its service network. The machine has no SSH server of its own.
{ self }:
{ lib, pkgs, ... }:
let
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
in
{
  name = "nixagent-session";
  nodes = {
    hub = {
      imports = [ self.nixosModules.hub ];
      environment.systemPackages = [
        pkgs.jq
        pkgs.python3
      ];
      services.openssh.enable = true;
      services.nixagent-hub = {
        enable = true;
        authorizedKeys = [ keys.snakeOilPublicKey ];
        network = {
          enable = true;
          openFirewall = true;
        };
      };
      users.users.root.openssh.authorizedKeys.keys = [ keys.snakeOilPublicKey ];
    };
    laptop.environment.systemPackages = [
      packages.hub
      pkgs.curl
    ];
    # A printer or a router in the client's network, with one page that may be
    # reached and one that may not.
    lan = {
      networking.firewall.allowedTCPPorts = [
        8080
        8081
      ];
      systemd.services.pages = {
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.python3 ];
        script = ''
          mkdir -p /run/a /run/b
          echo allowed > /run/a/index.html
          echo forbidden > /run/b/index.html
          python3 -m http.server -d /run/b 8081 &
          exec python3 -m http.server -d /run/a 8080
        '';
      };
    };
    office =
      { nodes, ... }:
      {
        imports = [ self.nixosModules.default ];
        environment.systemPackages = [ pkgs.curl ];
        # The other tests use iptables.
        networking.nftables.enable = true;
        services.nixagent = {
          enable = true;
          interval = 5;
          joinFile = "/var/lib/nixagent-join-code";
          network = {
            enable = true;
            name = "nixagent-test";
            peers = [ "tcp://hub:11020" ];
          };
          session = {
            enable = true;
            viewKeys = [ keys.snakeOilPublicKey ];
            repairKeys = [ keys.snakeOilEd25519PublicKey ];
            allowedAddresses = [ "${nodes.lan.networking.primaryIPAddress}:8080" ];
          };
        };
        specialisation.closed.configuration.services.nixagent.session.enable = lib.mkForce false;
      };
  };
  testScript =
    { nodes, ... }:
    ''
      import json
      import time

      start_all()
      data = "/var/lib/nixagent-hub"
      there = "${nodes.lan.networking.primaryIPAddress}"
      env = "export NIXAGENT_HUB=ssh://nixagent-hub@hub; "
      ctl = env + "nixagentctl "
      for m in [hub, laptop, office, lan]:
          m.wait_for_unit("multi-user.target")
      hub.wait_for_unit("sshd.service")
      lan.wait_for_open_port(8080)
      lan.wait_for_open_port(8081)

      laptop.succeed(
          "mkdir -m 700 -p /root/.ssh",
          "install -m 600 ${keys.snakeOilPrivateKey} /root/.ssh/id_ecdsa",
          "install -m 600 ${keys.snakeOilEd25519PrivateKey} /root/.ssh/repair",
          'ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/stranger',
          "ssh-keyscan hub > /root/.ssh/known_hosts",
          "nixagentctl init --addr 127.0.0.1:17443",
          "nixagentctl network --peers tcp://hub:11020",
          "sed -i 's/\"nixagent-[0-9a-f]*\"/\"nixagent-test\"/' /root/.local/share/nixagent/network.json",
          "nixagentctl known --accept",
          "bash ${../scripts/move-registry.sh} to root@hub",
      )
      hub.succeed("systemctl start nixagent-hub nixagent-hub-network")
      code = laptop.succeed(ctl + "join-code --tenant acme").strip()
      # Unlike succeed, this does not write the code into the log of the test.
      assert office.execute(f"umask 077; echo {code} > /var/lib/nixagent-join-code && systemctl restart nixagent-join")[0] == 0

      def waiting():
          return json.loads(laptop.succeed(ctl + "pending --json"))

      retry(lambda _: len(waiting()) == 1, timeout_seconds=180)
      laptop.succeed(ctl + f"approve {waiting()[0]['check']} --name acme/office")

      def online():
          laptop.wait_until_succeeds(ctl + "list | grep -E '^acme/office .* да '", timeout=240)

      online()
      machine = json.loads(laptop.succeed(ctl + "show acme/office"))["machine"]["id"]
      record = f"{data}/machines/{machine}"
      laptop.succeed(
          "printf '%s\\n' 'Host acme-office' 'IdentityFile /root/.ssh/id_ecdsa' 'Host acme-office-repair' 'IdentityFile /root/.ssh/repair' > /root/.ssh/config",
          ctl + "ssh-config acme/office >> /root/.ssh/config",
      )

      def units():
          return office.succeed("systemctl list-units --plain --no-legend 'nixagent-session@*'").split("\n")[:-1]

      def quiet():
          laptop.execute("ssh -O exit acme-office")
          retry(lambda _: units() == [], timeout_seconds=60)

      def ssh(arguments, host="acme-office", ok: bool | None = True):
          status, out = laptop.execute(env + f"timeout 100 ssh -o BatchMode=yes {arguments.replace('HOST', host)} 2>&1")
          print(status, out)
          # 255 is ssh itself and 124 the time limit. A refused command has its own code.
          assert status == 0 if ok else status not in ([0, 124, 255] if ok is False else [0, 124]), (arguments, status, out)
          return out

      with subtest("nothing runs and nothing listens before a session"):
          assert units() == []
          office.fail("pgrep -x sshd")
          assert ":22 " not in office.succeed("ss -Hltn")
          assert office.succeed("stat -c '%U %a' /run/nixagent-session.sock").split() == ["nixagent", "600"]

      with subtest("a command, a shared connection and its trace"):
          assert "nixagent-view" in ssh("HOST id -un")
          first = units()
          assert len(first) == 1, first
          assert "active" in ssh("HOST systemctl is-active nixagent")
          assert "nixagent" in ssh("HOST journalctl -u nixagent -n 50 -o cat")
          assert units() == first
          assert ssh("HOST exit 7", ok=False) == ""
          office.succeed("journalctl -t nixagent-session -o cat | grep \"nixagent-view: команда 'id -un'\"")
          office.succeed("journalctl -o cat | grep 'Accepted publickey for nixagent-view'")

      with subtest("files in both directions"):
          laptop.succeed("head -c 3000000 /dev/urandom > /root/file")
          for how in ["", "-O "]:
              laptop.succeed(
                  env + f"timeout 100 scp {how}/root/file acme-office:/tmp/file",
                  env + f"timeout 100 scp {how}acme-office:/tmp/file /root/back",
                  "cmp /root/file /root/back; rm /root/back",
              )

      with subtest("the view key changes nothing"):
          ssh("HOST sudo -n true", ok=False)
          ssh("HOST systemctl restart nixagent", ok=False)
          ssh("HOST cat /var/lib/nixagent/agent.key", ok=False)
          ssh("HOST cat /var/lib/nixagent-session/ssh_host_ed25519_key", ok=False)

      with subtest("only the allowed address, by forwarding and by command"):
          quiet()
          laptop.succeed(env + f"ssh -f -N -L 9080:{there}:8080 -L 9081:{there}:8081 acme-office")
          assert "allowed" in laptop.succeed("curl -sS -m 20 http://127.0.0.1:9080/")
          laptop.fail("curl -sS -m 20 http://127.0.0.1:9081/")
          office.succeed("journalctl -o cat | grep 'request was denied'")
          office.succeed(f"journalctl -k -o cat | grep 'nixagent-session: .*DST={there} .*DPT=8080'")
          assert "allowed" in ssh(f"HOST curl -sS -m 10 http://{there}:8080/")
          ssh(f"HOST curl -sS -m 10 http://{there}:8081/", ok=False)
          # The table holds back only this user.
          office.succeed(f"curl -sS -m 10 http://{there}:8081/ | grep forbidden")
          ssh("-o ExitOnForwardFailure=yes -S none -R 9999:127.0.0.1:22 HOST true", ok=None)
          laptop.fail(env + "timeout 60 ssh -S none -W 127.0.0.1:7443 acme-office < /dev/null | grep .")
          quiet()

      with subtest("the repair key has sudo and never shares a connection"):
          assert "root" in ssh("HOST sudo -n id -un", host="acme-office-repair")
          retry(lambda _: units() == [], timeout_seconds=30)

      with subtest("the firewall of the machine keeps the limits of a session"):
          ssh("HOST true")
          first = units()
          first_pid = office.succeed(f"systemctl show -P MainPID {first[0].split()[0]}").strip()
          office.succeed("systemctl reload nftables")
          assert "allowed" in ssh(f"HOST curl -sS -m 10 http://{there}:8080/")
          ssh(f"HOST curl -sS -m 10 http://{there}:8081/", ok=False)
          assert units() == first
          # A restart removes all rules for a moment, so the session ends. systemd
          # starts its unit again, but without a connection, and sshd leaves at once.
          logins = "journalctl -o cat | grep -c 'Accepted publickey for nixagent-view'"
          before = office.succeed(logins)
          office.succeed("systemctl restart nftables")
          office.fail(f"kill -0 {first_pid}")
          retry(lambda _: units() == [], timeout_seconds=30)
          print(office.succeed("journalctl -u 'nixagent-session@*' -n 30 -o short-monotonic"))
          assert office.succeed(logins) == before
          assert office.succeed("systemctl --failed --plain --no-legend").strip() == ""
          quiet()
          ssh(f"HOST curl -sS -m 10 http://{there}:8081/", ok=False)
          quiet()

      with subtest("the operator key alone does not log in"):
          out = ssh("-S none -o IdentityFile=none -o IdentityFile=/root/.ssh/stranger -F /root/.ssh/strange HOST true", ok=None) if laptop.execute("grep -v IdentityFile /root/.ssh/config > /root/.ssh/strange")[0] == 0 else ""
          assert "Permission denied" in out, out

      with subtest("the end of the time ends also the commands"):
          began = time.time()
          ssh("-S none -o ProxyCommand='nixagentctl tunnel acme/office --valid 25s' HOST 'sleep 4321 & sleep 4321'", ok=None)
          assert 10 < time.time() - began < 60
          office.succeed("journalctl -t nixagent-session -o cat | grep 'команда .sleep 4321 & sleep 4321'")
          retry(lambda _: units() == [], timeout_seconds=30)
          office.fail("pgrep -f 'sleep [4]321'")
          assert office.succeed("systemctl --failed --plain --no-legend").strip() == ""
          out = ssh("-S none -o ProxyCommand='nixagentctl tunnel acme/office --valid 2h' HOST true", ok=None)
          assert "до 30m" in out, out

      with subtest("reports go on during large transfers"):
          def seen():
              return hub.succeed(f"jq -r .seen {record}/status.json").strip()

          load = env + "ssh -S none acme-office 'head -c 100G /dev/zero' 2> /dev/null | dd bs=1M of=/dev/null status=progress 2> /tmp/load"
          for n in range(3):
              laptop.succeed(f"systemd-run --unit=load{n} --setenv=HOME=/root --setenv=PATH=$PATH bash -c \"{load}{n}\"")
          retry(lambda _: len(units()) == 3, timeout_seconds=60)
          changes, last, longest = 0, seen(), 0.0
          moment = time.time()
          def received():
              return [int(laptop.succeed(f"tr '\\r' '\\n' < /tmp/load{n} | grep bytes | tail -1").split()[0]) for n in range(3)]

          for n in range(3):
              laptop.wait_until_succeeds(f"grep -q bytes /tmp/load{n}", timeout=60)
          early = received()
          for _ in range(60):
              time.sleep(1)
              if (now := seen()) != last:
                  longest, last, moment, changes = max(longest, time.time() - moment), now, time.time(), changes + 1
          longest = max(longest, time.time() - moment)
          sent = received()
          assert len(units()) == 3
          moved = office.succeed("cat /sys/fs/cgroup/system.slice/nixagent.service/memory.peak").strip()
          print(f"отчети {changes}, най-дълга пауза {longest:.1f} s, най-много памет на агента {moved}, пренесени {sent}")
          assert all(b - a > 20 * 2**20 for a, b in zip(early, sent)), (early, sent)
          assert changes >= 6 and longest < 20, (changes, longest)
          assert int(moved) < 80 * 2**20
          laptop.succeed("systemctl stop load0 load1 load2")
          retry(lambda _: units() == [], timeout_seconds=60)

      with subtest("a restart of the agent ends the session and the next one works"):
          laptop.succeed("systemd-run --unit=long --setenv=HOME=/root --setenv=PATH=$PATH bash -c \"" + env + "ssh -S none acme-office 'sleep 5432'\"")
          office.wait_until_succeeds("pgrep -f 'sleep [5]432'", timeout=60)
          office.succeed("systemctl restart nixagent")
          office.wait_until_fails("pgrep -f 'sleep [5]432'", timeout=30)
          laptop.wait_until_fails("systemctl is-active long", timeout=60)
          online()
          assert "nixagent-view" in ssh("-S none HOST id -un")
          hub.succeed(f"grep -h 'рестарт' {record}/results/*.json")

      with subtest("the hub cannot open a session"):
          newest = hub.succeed(f"ls {record}/orders | tail -1").strip()
          seq = int(newest.split(".")[0]) + 5
          ask = json.dumps({"machine": machine, "seq": seq, "expires": "EXPIRES"})
          hub.succeed(f"jq '.seq = {seq}' {record}/orders/{newest} > /tmp/order")
          hub.succeed(f"install -o nixagent-hub -m 600 /tmp/order {record}/orders/{seq:012d}.json")
          hub.succeed("cat > /tmp/open.py <<'EOF'\n" + f"""
      import datetime, socket
      soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10)
      s = socket.socket(socket.AF_UNIX)
      s.settimeout(90)
      s.connect("{data}/session.sock")
      s.sendall(b'{ask}\\n'.replace(b"EXPIRES", soon.strftime("%Y-%m-%dT%H:%M:%SZ").encode()))
      f = s.makefile()
      print(f.readline(), f.readline())
      """.replace("\n      ", "\n") + "\nEOF")
          out = hub.succeed("runuser -u nixagent-hub -- python3 /tmp/open.py")
          assert "не съвпада" in out and "connected" not in out, out
          assert units() == []
          hub.succeed(f"rm {record}/orders/{seq:012d}.json {record}/results/{seq:012d}.json")

      with subtest("another server behind the hub is refused"):
          hub.succeed("systemctl stop nixagent-hub", "cat > /tmp/false.py <<'EOF'\n" + f"""
      import os, socket
      name = "{data}/session.sock"
      if os.path.exists(name):
          os.remove(name)
      l = socket.socket(socket.AF_UNIX)
      l.bind(name)
      l.listen()
      c, _ = l.accept()
      c.recv(4096)
      c.sendall(b'{{"state":"waiting"}}\\n')
      c.sendall(b'{{"state":"connected"}}\\nSSH-2.0-OpenSSH_10.6\\r\\n')
      c.recv(4096)
      """.replace("\n      ", "\n") + "\nEOF")
          hub.succeed("systemd-run --uid=nixagent-hub --unit=false-hub $(command -v python3) /tmp/false.py")
          hub.wait_until_succeeds(f"test -S {data}/session.sock")
          out = ssh("-S none HOST true", ok=None)
          assert "не е потвърден" in out, out
          hub.execute("systemctl stop false-hub")
          hub.succeed("systemctl start nixagent-hub")
          online()

      with subtest("the machine keeps its key after a reboot"):
          office.shutdown()
          before = seen()
          office.start()
          office.wait_for_unit("multi-user.target")
          retry(lambda _: seen() != before, timeout_seconds=180)
          assert "nixagent-view" in ssh("-S none HOST id -un")

      with subtest("a changed key of a known server is refused"):
          office.succeed("rm /var/lib/nixagent-session/*", "systemctl restart nixagent-session-key")
          assert "--accept" in ssh("-S none HOST true", ok=None)
          laptop.succeed(ctl + "ssh-config acme/office --accept")
          ssh("-S none HOST true")

      with subtest("switched off, the machine refuses"):
          office.succeed("/run/current-system/specialisation/closed/bin/switch-to-configuration test")
          online()
          retry(lambda _: "session" not in json.loads(laptop.succeed(ctl + "show acme/office"))["status"]["report"]["capabilities"], timeout_seconds=60)
          assert "не приема сервизни сесии" in ssh("-S none HOST true", ok=None)
          office.fail("test -e /run/nixagent-session.sock", "id nixagent-repair", "ls /etc/nixagent-session/*")
          office.succeed("${lib.getExe pkgs.nftables} list tables > /tmp/tables")
          office.fail("grep nixagent_session /tmp/tables")

      with subtest("the trace at the hub"):
          events = [json.loads(line) for line in hub.succeed(f"cat {record}/sessions.jsonl").splitlines()]
          assert {"opened", "closed", "refused"} <= {e["event"] for e in events}, events
          assert hub.succeed(f"find {data} ! -user nixagent-hub") == ""
    '';
}
