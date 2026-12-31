{
  self,
  uefi ? false,
  network ? false,
}:
{ lib, pkgs, ... }:
let
  package = self.packages.${pkgs.stdenv.hostPlatform.system}.hub;
  # What nixagentctl pack writes for the first machine. The test compares them.
  profile = {
    v = 1;
    name = "pc1";
    mode = "apply";
    notices = [ "https://admin/notice.json" ];
    network = {
      name = "nixagent-test";
      address = "10.199.0.2";
      hub = "10.199.0.1:7443";
      local = "127.0.0.1:17443";
      peers = [ "tcp://admin:11020" ];
    };
  };
  asAgent = "${pkgs.util-linux}/bin/setpriv --reuid=nixagent --regid=nixagent --clear-groups /bin/sh -c";
  easytier = lib.getExe' pkgs.easytier "easytier-core";
  service = lib.getExe' self.packages.${pkgs.stdenv.hostPlatform.system}.easytier "easytier-core";
  # An ordinary EasyTier network of the user, with the same addresses.
  userNetwork = {
    networking.firewall.allowedTCPPorts = [ 11010 ];
    systemd.services.user-easytier = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      path = [ pkgs.iproute2 ];
      environment.ET_NETWORK_SECRET = "user-secret";
      serviceConfig.ExecStart = "${easytier} --network-name office --dev-name easytier0 --ipv4 10.199.0.1/16 --listeners tcp://0.0.0.0:11010 --rpc-portal 127.0.0.1:15888";
    };
    systemd.services.private = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${lib.getExe pkgs.python3} -m http.server 8099 --bind 127.0.0.1 --directory /etc/nixagent";
    };
  };
  machine = {
    imports = [ self.nixosModules.default ] ++ lib.optional network userNetwork;
    services.nixagent = {
      enable = true;
      mode = "apply";
      profile = lib.mkIf network (builtins.toFile "nixagent.json" (builtins.toJSON profile));
      network.secretFile = lib.mkIf network "/var/lib/network-secret";
      interval = 5;
      revision = lib.mkDefault "rev-1";
      exportFiles = [ "/var/lib/machine.toml" ];
    };
    networking.hostName = "pc1";
    # For requests in the name of a compromised agent.
    environment.systemPackages = [
      pkgs.socat
      # Marks the clock as kept by NTP, which the test network does not have.
      (pkgs.writers.writePython3Bin "clock-synced" { } ''
        import ctypes
        import struct

        ADJ_MAXERROR, ADJ_ESTERROR, ADJ_STATUS = 4, 8, 16
        modes = ADJ_MAXERROR | ADJ_ESTERROR | ADJ_STATUS
        timex = struct.pack("I4xqqqqi", modes, 0, 0, 0, 0, 0)
        state = ctypes.CDLL(None).adjtimex(ctypes.create_string_buffer(timex, 512))
        assert state == 0, state
      '')
    ];
    networking.firewall.enable = true;
    nix.settings = {
      substituters = lib.mkForce [ "http://admin:8080" ];
      connect-timeout = 3;
    };
    # The cache key is generated during the test.
    nix.extraOptions = "!include /var/lib/test-cache.conf";
    virtualisation = {
      memorySize = 2048;
      diskSize = 8192;
      cores = 2;
      useBootLoader = true;
      useEFIBoot = uefi;
      # The image is built exactly full. Grow it to diskSize on first boot.
      fileSystems."/".autoResize = true;
      writableStore = true;
    };
    boot.loader.grub.enable = !uefi;
    boot.loader.systemd-boot.enable = uefi;
    boot.loader.timeout = 1;
    boot.growPartition = true;
    system.switch.enable = true;
  };
  variants = {
    good = {
      services.nixagent.revision = "rev-2";
      environment.etc."new-version".text = "2";
    };
    failing.systemd.services.broken = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "/run/current-system/sw/bin/false";
    };
    offline.systemd.services.nixagent.serviceConfig.IPAddressDeny = "any";
    # Put in place on the machine itself, as maintenance tools do.
    local.environment.etc."local-change".text = "yes";
    agentless.services.nixagent.enable = lib.mkForce false;
  };
in
{
  name = "nixagent-update" + lib.optionalString uefi "-uefi" + lib.optionalString network "-network";
  nodes = {
    admin =
      { nodes, ... }:
      {
        environment.systemPackages = [
          package
          pkgs.easytier
        ];
        networking.firewall.allowedTCPPorts = [
          # Through the service network the hub itself stays closed.
          (if network then 11020 else 7443)
          8080
        ];
        systemd.services.hub-network = lib.mkIf network {
          environment.NIXAGENT_DIR = "/var/lib/hub";
          serviceConfig.ExecStart = "${lib.getExe package} network-serve";
        };
        # The administrator already has every built system.
        virtualisation.additionalPaths = lib.attrValues nodes.pc1.test.systems;
        virtualisation.diskSize = 8192;
        virtualisation.writableStore = true;
        services.nginx = {
          enable = true;
          virtualHosts.cache = {
            listen = [
              {
                addr = "0.0.0.0";
                port = 8080;
              }
            ];
            root = "/srv/cache";
          };
        };
        systemd.tmpfiles.rules = [ "d /srv/cache 0755 root root -" ];
        systemd.services.hub = {
          environment = {
            NIXAGENT_DIR = "/var/lib/hub";
            NIXAGENT_KEYS = "/nonexistent";
          };
          serviceConfig.ExecStart = "${lib.getExe package} serve";
        };
      };
    # Only this machine boots. The other systems are variants of it, so the test
    # builds one disk image.
    pc1 =
      { extendModules, ... }:
      {
        imports = [ machine ];
        options.test.systems = lib.mkOption { type = lib.types.attrsOf lib.types.package; };
        config.test.systems = lib.mapAttrs (
          _: module: (extendModules { modules = [ module ]; }).config.system.build.toplevel
        ) variants;
      };
  };

  testScript =
    { nodes, ... }:
    let
      top = n: nodes.pc1.test.systems.${n};
    in
    ''
      import json

      network = ${if network then "True" else "False"}

      ctl = "NIXAGENT_DIR=/var/lib/hub NIXAGENT_KEYS=/root/keys nixagentctl "
      systems = {
          "good": "${top "good"}",
          "failing": "${top "failing"}",
          "offline": "${top "offline"}",
          "agentless": "${top "agentless"}",
          "local": "${top "local"}",
      }

      def current():
          return pc1.succeed("readlink -f /run/current-system").strip()

      def profile():
          return pc1.succeed("readlink -f /nix/var/nix/profiles/system").strip()

      def publish(name):
          admin.succeed(
              f"nix --extra-experimental-features nix-command copy --no-check-sigs --to 'file:///srv/cache?secret-key=/root/cache.secret&compression=none' {systems[name]}"
          )

      admin.start()
      pc1.start()
      admin.wait_for_unit("multi-user.target")
      pc1.wait_for_unit("nixagent.service")
      admin.succeed(ctl + "init --addr ${
        if network then "127.0.0.1:17443" else "admin:7443"
      }", "systemctl start hub")
      admin.wait_for_open_port(7443)
      admin.succeed("ls /var/lib/hub/hub.key && ! ls /var/lib/hub/release.key")
      admin.succeed("nix-store --generate-binary-cache-key test-cache /root/cache.secret /root/cache.public")
      key = admin.succeed("cat /root/cache.public").strip()
      pc1.succeed(f"echo 'extra-trusted-public-keys = {key}' > /var/lib/test-cache.conf", "systemctl restart nix-daemon")

      with subtest("enrolment and monitoring"):
          if network:
              admin.succeed(ctl + "network --peers tcp://admin:11020 >&2")
              # A fixed name, so that the systems could be built before the test.
              admin.succeed("sed -i 's/\"nixagent-[0-9a-f]*\"/\"nixagent-test\"/' /var/lib/hub/network.json", ctl + "known --accept >&2", "systemctl start hub-network")
              admin.wait_for_open_port(11020)
              admin.succeed(ctl + "notice --sources https://admin/notice.json >&2")
              admin.succeed(ctl + "pack pc1 --project nix2office --mode apply --out /root/pc1 >&2")
              made = json.loads(admin.succeed("cat /root/pc1/nixagent.json"))
              assert made == json.loads('${builtins.toJSON profile}'), made
              access = json.loads(admin.succeed("cat /root/pc1/nixagent-secret.json"))
              pc1.succeed(f"umask 077; printf %s {access['network-secret']} > /var/lib/network-secret", "systemctl restart nixagent-network")
              token = access["invite"]
          if not network:
              token = admin.succeed(ctl + "invite pc1 --project nix2office 2>/dev/null").strip()
          pc1.wait_until_succeeds(f"echo {token} | nixagent enroll", timeout=180)
          pc1.fail(f"echo {token} | nixagent enroll")
          admin.wait_until_succeeds(ctl + "list | grep -E '^pc1 .* да '")
          sample = json.loads(admin.succeed(ctl + "show pc1"))["status"]["report"]
          assert sample["mem_total"] > 0 and sample["failed_units"] == [], sample
          pc1.succeed("echo 'hostname = \"pc1\"' > /var/lib/machine.toml")
          out = json.loads(admin.succeed(ctl + "config pc1"))
          assert out["source"]["revision"] == "rev-1", out
          assert "pc1" in out["files"]["/var/lib/machine.toml"], out
          url = admin.succeed(ctl + "dashboard").strip()
          admin.fail("curl -sf http://127.0.0.1:7480/")
          admin.fail(f"curl -sf -H 'Host: evil.example:7480' '{url}'")
          page = admin.succeed(f"curl -sf -c /tmp/jar '{url}' >/dev/null; curl -sf -b /tmp/jar http://127.0.0.1:7480/")
          assert "на линия" in page, page
          admin.fail(f"curl -sf '{url}'")
          pc1.fail("curl -s --max-time 5 http://admin:7480/")

      if network:
          with subtest("the service network leads only to the hub"):
              print(pc1.succeed("ip -br addr; ip route; systemctl show nixagent-network -p MemoryCurrent -p MemoryPeak"))
              assert pc1.succeed("ip -br link | grep -c easytier").strip() == "1"
              print(pc1.succeed("ss -ntuapH | grep easytier"))
              pid = pc1.succeed("systemctl show -P MainPID nixagent-network").strip()
              sockets = [l.split() for l in pc1.succeed("ss -ntulpH").splitlines() if f"pid={pid}," in l]
              outside = [s[4].rsplit(":", 1)[1] for s in sockets if not s[4].startswith("127.0.0.1")]
              print("closed by the firewall only:", outside)
              for port in outside:
                  admin.fail(f"timeout 5 bash -c '</dev/tcp/pc1/{port}'")
              # The same check does reach an open port.
              admin.succeed("timeout 5 bash -c '</dev/tcp/pc1/11010'")
              secret = pc1.succeed("cat /var/lib/network-secret").strip()
              code, out = pc1.execute("${lib.getExe' pkgs.easytier "easytier-cli"} -p 127.0.0.1:15899 node config 2>&1", timeout=30)
              assert secret not in out, "the portal shows the secret"
              pc1.fail(f"journalctl -b | grep -F {secret}")
              pc1.fail(f"grep -aF {secret} /proc/$(systemctl show -P MainPID nixagent-network)/cmdline")
              # The hub's own secret, used by a member that writes its own rules.
              secret = json.loads(admin.succeed("cat /var/lib/hub/network.json"))["secret"]
              pc1.fail(f"grep -aF {secret} /var/lib/network-secret /var/lib/hub-invite 2>/dev/null")
              def probe(unit, port, target):
                  pc1.succeed(f"systemd-run --unit={unit} -E ET_NETWORK_SECRET={secret} ${service} --secure-mode true --network-name nixagent-test --no-tun true --ipv4 10.199.9.{port % 100}/16 --no-listener --peers tcp://admin:11020 --rpc-portal 127.0.0.1:0 --port-forward tcp://127.0.0.1:{port}/{target}")
              # The same service is reachable on a node without the restriction.
              pc1.succeed(f"systemd-run --unit=open -E ET_NETWORK_SECRET={secret} ${service} --secure-mode true --network-name nixagent-test --no-tun true --ipv4 10.199.9.1/16 --no-listener --peers tcp://admin:11020 --rpc-portal 127.0.0.1:0")
              probe("control", 18011, "10.199.9.1:8099")
              probe("attack", 18012, "10.199.0.2:8099")
              pc1.wait_until_succeeds("curl -sf --max-time 5 http://127.0.0.1:18011/source.json", timeout=120)
              for _ in range(3):
                  pc1.fail("curl -sf --max-time 8 http://127.0.0.1:18012/source.json")
              pc1.succeed("systemctl stop open control attack")

      with subtest("the agent has no root and cannot reach the journal"):
          pid = pc1.succeed("systemctl show -P MainPID nixagent").strip()
          status = pc1.succeed(f"cat /proc/{pid}/status")
          assert "CapEff:\t0000000000000000" in status and "Uid:\t0" not in status, status
          assert pc1.succeed("stat -c %U:%a /run/nixagent-executor.sock").strip() == "nixagent:600"
          assert pc1.succeed("stat -c %U:%G:%a /var/lib/nixagent-executor").strip() == "root:nixagent:2750"
          pc1.fail("${asAgent} 'echo x > /var/lib/nixagent-executor/state.json'")
          pc1.fail("${asAgent} 'touch /var/lib/nixagent-executor/x'")
          pc1.fail("su -s /bin/sh nobody -c 'test -w /run/nixagent-executor.sock'")

      # The restarts further down lose the mark, so later updates go by the hub again.
      with subtest("the agent sees whether its clock is synchronized"):
          pc1.succeed("journalctl -b -u nixagent | grep -F 'часовникът не е сверен'")
          pc1.fail("journalctl -b -u nixagent | grep -F 'часовникът е сверен'")
          pc1.succeed("clock-synced")
          pc1.wait_until_succeeds("journalctl -b -u nixagent | grep -F 'часовникът е сверен'", timeout=60)

      def ask(request):
          pc1.succeed(f"cat > /tmp/request <<'EOF'\n{json.dumps(request)}\nEOF\nchmod 644 /tmp/request")
          return json.loads(pc1.succeed("${asAgent} '${lib.getExe pkgs.socat} -t 60 - UNIX-CONNECT:/run/nixagent-executor.sock < /tmp/request'"))

      # The booted system must be the profile, as on an installed machine.
      first = current()
      pc1.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {first}")

      print(pc1.succeed("df -h /"))

      with subtest("a missing or unsigned system changes nothing"):
          err = admin.fail(ctl + f"deliver pc1 --path {systems['good']} 2>&1")
          assert "свалянето не успя" in err, err
          admin.succeed(f"nix --extra-experimental-features nix-command copy --no-check-sigs --to 'file:///srv/cache?compression=none' {systems['good']}")
          admin.fail(ctl + f"deliver pc1 --path {systems['good']} 2>&1")
          assert current() == first
          admin.succeed("rm -rf /srv/cache/*")
          pc1.succeed("rm -rf /root/.cache/nix")

      with subtest("staging downloads without switching"):
          publish("good")
          admin.succeed(ctl + f"deliver pc1 --path {systems['good']} >&2")
          pc1.succeed(f"nix-store --check-validity {systems['good']}")
          assert current() == first and profile() == first

      with subtest("a failing service goes back"):
          publish("failing")
          err = admin.fail(ctl + f"deliver pc1 --apply --path {systems['failing']} 2>&1")
          assert "Върната е предишната система" in err, err
          assert current() == first and profile() == first

      with subtest("a system without the agent goes back"):
          publish("agentless")
          err = admin.fail(ctl + f"deliver pc1 --apply --path {systems['agentless']} 2>&1")
          assert "агентът не работи" in err, err
          assert current() == first and profile() == first
          pc1.wait_for_unit("nixagent.service")

      with subtest("a system that cannot reach the hub goes back"):
          publish("offline")
          err = admin.fail(ctl + f"deliver pc1 --apply --path {systems['offline']} 2>&1")
          assert "не успя да се свърже" in err, err
          assert current() == first and profile() == first

      with subtest("power loss during an update starts the old system"):
          admin.succeed(ctl + f"deliver pc1 --apply --wait 1s --path {systems['offline']} >&2")
          pc1.wait_until_succeeds("grep -q '\"switched\": \"20' /var/lib/nixagent-executor/apply.json && readlink -f /run/current-system | grep -qxF " + systems["offline"])
          stolen = json.loads(pc1.succeed("cat /var/lib/nixagent/state.json"))["queue"][0]["task"]
          pc1.crash()
          pc1.start()
          pc1.wait_for_unit("nixagent.service")
          assert current() == first and profile() == first
          admin.wait_until_succeeds(ctl + "show pc1 | grep -q 'рестартира по време'")
          pc1.succeed("journalctl -b -u nixagent | grep -F 'часовникът не е сверен'")

      with subtest("a killed executor goes back without the agent"):
          admin.succeed(ctl + f"deliver pc1 --apply --wait 1s --path {systems['offline']} >&2")
          pc1.wait_until_succeeds("grep -q '\"switched\": \"20' /var/lib/nixagent-executor/apply.json && readlink -f /run/current-system | grep -qxF " + systems["offline"])
          pc1.succeed("systemctl stop nixagent", "systemctl kill -s KILL nixagent-apply")
          pc1.wait_until_succeeds("grep -q '\"phase\": \"done\"' /var/lib/nixagent-executor/apply.json", timeout=120)
          assert current() == first and profile() == first
          pc1.succeed("systemctl start nixagent")
          admin.wait_until_succeeds(ctl + "show pc1 | grep -q 'обновяването беше прекъснато'")

      with subtest("a healthy update stays after a restart"):
          admin.succeed(ctl + f"deliver pc1 --apply --path {systems['good']} >&2")
          assert current() == systems["good"] and profile() == systems["good"]
          pc1.shutdown()
          pc1.start()
          pc1.wait_for_unit("nixagent.service")
          assert current() == systems["good"], current()
          admin.wait_until_succeeds(ctl + "list --json | grep -q rev-2")

      with subtest("a compromised agent cannot make the executor act"):
          before = pc1.succeed("cat /var/lib/nixagent-executor/state.json")
          reply = ask({"v": 1, "task": stolen})
          assert "вече е изпълнявана" in reply["error"], reply
          forged = json.loads(json.dumps(stolen))
          forged["order"]["sig"] = "A" * 86 + "=="
          reply = ask({"v": 1, "task": forged, "trust": [forged["order"]]})
          assert "невалиден подпис" in reply["error"], reply
          assert "error" in ask({"v": 1, "command": "id"})
          assert before == pc1.succeed("cat /var/lib/nixagent-executor/state.json")
          assert current() == systems["good"]
          # Without its own state the agent stays out. The executor keeps its counters.
          pc1.succeed("systemctl stop nixagent; mv /var/lib/nixagent/state.json /root/kept; systemctl start nixagent")
          assert before == pc1.succeed("cat /var/lib/nixagent-executor/state.json")
          pc1.succeed("systemctl stop nixagent; mv /root/kept /var/lib/nixagent/state.json; systemctl start nixagent")
          pc1.succeed('test -z "$(systemctl list-units --failed --no-legend --plain --no-pager)"')

      with subtest("a change made on the machine wins over an update"):
          publish("local")
          pc1.succeed(f"nix-store --realise {systems['local']} >&2")
          admin.succeed(ctl + f"deliver pc1 --apply --wait 1s --path {systems['offline']} >&2")
          pc1.wait_until_succeeds("grep -q '\"switched\": \"20' /var/lib/nixagent-executor/apply.json && readlink -f /run/current-system | grep -qxF " + systems["offline"])
          pc1.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {systems['local']}", f"{systems['local']}/bin/switch-to-configuration switch >&2")
          admin.wait_until_succeeds(ctl + "show pc1 | grep -q 'оставена е както е'")
          assert current() == systems["local"] and profile() == systems["local"]
          admin.wait_until_succeeds(ctl + "list | grep -q 'сменена на място'")

      with subtest("a local change is replaced only on purpose"):
          err = admin.fail(ctl + f"deliver pc1 --apply --path {systems['good']} 2>&1")
          assert "--replace-local" in err, err
          assert current() == systems["local"]
          admin.succeed(ctl + f"deliver pc1 --apply --replace-local --path {systems['good']} >&2")
          assert current() == systems["good"] and profile() == systems["good"]
          admin.wait_until_fails(ctl + "list | grep -q 'сменена на място'")

      with subtest("measured agent memory"):
          pc1.sleep(20)
          print(pc1.succeed("systemctl show nixagent -p MemoryCurrent -p MemoryPeak -p CPUUsageNSec; grep -E 'VmRSS|RssAnon' /proc/$(systemctl show -P MainPID nixagent)/status"))

      if network:
          with subtest("a signed notice adds a meeting node without a new system"):
              before = pc1.succeed("systemctl show -P MainPID nixagent-network")
              admin.succeed(ctl + "network --peers tcp://admin:11020,tcp://192.0.2.1:11020 >&2", ctl + "notice >&2")
              pc1.wait_until_succeeds("grep -qxF tcp://192.0.2.1:11020 /run/nixagent/peers-*", timeout=90)
              pc1.wait_until_succeeds("pgrep -af easytier-core | grep -F 10.199.0.2 | grep -qF tcp://192.0.2.1:11020", timeout=60)
              assert before != pc1.succeed("systemctl show -P MainPID nixagent-network")
              pc1.succeed("systemctl restart nixagent")
              # The list may still show the contact from before the restart.
              # The hub refuses curl, which has no key. Only the completed handshake counts.
              hello = "t=$(curl -sk --max-time 5 -o /dev/null -w '%{time_appconnect}' https://127.0.0.1:17443/ || true); test \"$t\" != 0.000000"
              pc1.wait_until_succeeds(hello, timeout=60)

          with subtest("a revoked machine leaves the service network and stays out"):
              pc1.succeed(hello)
              admin.succeed(ctl + "revoke pc1")
              pc1.wait_until_fails(hello, timeout=60)
              pc1.succeed("systemctl restart nixagent-network")
              pc1.sleep(20)
              pc1.fail(hello)
              # The network itself still runs, so only the machine was cut.
              admin.succeed("systemctl is-active hub-network", "pgrep -x easytier-core", "ss -ltnH | grep -q ':11020 '")
    '';
}
