{ self }:
{
  name = "nixagent-monitor";
  nodes.machine = { pkgs, ... }: {
    imports = [ self.nixosModules.default ];
    environment.systemPackages = [ pkgs.socat ];
    services.nixagent.enable = true;
    systemd.services."nixagent-monitor@".serviceConfig.ExecStartPre =
      "${pkgs.coreutils}/bin/test ! -e /run/fail-sample";
  };
  testScript = ''
    import json

    machine.wait_for_unit("nixagent-monitor.socket")
    machine.succeed("test $(stat -c %U:%a /run/nixagent-monitor.sock) = nixagent:600")
    machine.fail("nixagent-monitor")
    machine.fail("su -s /bin/sh nobody -c 'test -w /run/nixagent-monitor.sock'")
    # Without mode apply there is no way to root at all.
    machine.fail("test -e /run/nixagent-executor.sock")
    read_sample = "timeout 15 socat -u UNIX-CONNECT:/run/nixagent-monitor.sock STDOUT"
    machine.succeed("touch /run/fail-sample")
    status, output = machine.execute(read_sample)
    assert status != 124 and not output.startswith("{"), (status, output)
    machine.wait_until_succeeds("journalctl -b -u 'nixagent-monitor@*' -o cat | grep 'Failed with result'")
    machine.wait_until_succeeds(
        'failed=$(systemctl list-units --failed --no-legend --plain --no-pager) && test -z "$failed"'
    )
    machine.succeed("rm /run/fail-sample")
    for _ in range(2):
        sample = json.loads(machine.succeed(read_sample))
        assert sample["mem_total"] > 0 and sample["cpus"] > 0, sample
        assert sample["failed_units"] == [], sample
        assert any(d["mount"] == "/" for d in sample["disks"]), sample

    # An older version ran as root. Its private files must move to the new user.
    machine.wait_for_unit("nixagent.service")
    machine.succeed(
        "systemctl stop nixagent",
        "echo '{}' > /var/lib/nixagent/state.json",
        "chmod 600 /var/lib/nixagent/state.json",
        # After a rollback only the files may belong to root.
        "chown root:root /var/lib/nixagent/state.json",
        "chown nixagent:nixagent /var/lib/nixagent",
        "systemctl start nixagent",
    )
    machine.wait_until_succeeds("journalctl -b -u nixagent -o cat | grep 'state.json е от'")
    owners = machine.succeed("stat -c %U:%a /var/lib/nixagent /var/lib/nixagent/state.json").split()
    assert owners == ["nixagent:700", "nixagent:600"], owners
  '';
}
