# nixagent

A pull-based agent for Nix machines, and a hub that belongs to the administrator.
Machines connect out to the hub, report their state and download approved systems
from any signed Nix cache. The hub may run on a laptop that is often switched off.

> **0.1 beta.** Reporting works on real machines. Applying updates has been tested
> only in virtual machines. The command line, the dashboard and the
> [full guide](docs/guide-bg.md) are in Bulgarian.

## What it does

- **Watches.** Disk, memory, temperature, failed services, network and installed packages.
- **Delivers.** Systems are signed on the administrator's computer. The machine never builds or evaluates.
- **Rolls back.** An update stays only if the machine's services are healthy and it can reach the hub again.
- **Limits itself.** Each machine sets its own mode, and the hub cannot extend it.
- **Works behind NAT.** An optional EasyTier process adds no interface or route.

| Mode | What the administrator may do |
| --- | --- |
| `report` | see the machine's state (default) |
| `stage` | also download approved systems |
| `apply` | also apply them, with rollback |

The network-facing agent runs without root. In `apply` mode a separate executor with
root checks every signature again.

## Quick start

On the administrator's computer:

```sh
nix shell github:cheirekov/nixagent#hub
nixagentctl init --addr hub.example.com:7443
nixagentctl serve
nixagentctl dashboard                                   # in another terminal
nixagentctl join-code --tenant acme --max 5 --out ./acme
```

Port 7443/TCP on that computer must be reachable from the machines. The guide
describes the setup for a hub behind NAT.

On every NixOS machine:

```nix
{
  imports = [ inputs.nixagent.nixosModules.default ];
  services.nixagent = {
    enable = true;
    profile = ./nixagent.json;                  # public, the same for all
    joinFile = "/run/secrets/nixagent-join";    # secret, keep it out of the Nix store
  };
}
```

The machine now waits. Compare its code from `journalctl -u nixagent-join` with the
one at the hub, then approve it:

```sh
nixagentctl pending
nixagentctl approve 3f9a-12bc-77de --name office
```

`init` creates your signing keys in `~/.local/share/nixagent-keys`. Back them up and
move `recovery.key` to offline storage.

## Status

| Part | State |
| --- | --- |
| Reports, inventory, dashboard | used on a real NixOS machine |
| Service network and relay on NixOS | used on real machines |
| Joining with approval | tested in virtual machines |
| Hub on a server with the signing keys on a laptop | used on a real NixOS server |
| Download, apply and rollback on NixOS | tested in virtual machines with GRUB and systemd-boot |
| Home Manager | reports and downloads only |
| Relay installer for other Linux systems | used on Ubuntu 22.04, tested in virtual machines with Fedora 45 and openSUSE Leap 16.1 |
| Relay with Docker | tested in a virtual machine with Ubuntu 22.04 |
| A kernel that does not boot | not detected, choose the previous generation in the boot menu |

## Documentation

- [Full guide](docs/guide-bg.md) (Bulgarian)
- [Transport measurements and decisions](docs/transport-bg.md) (Bulgarian)
- [Compatibility between versions](docs/compatibility.md)
- [Changelog](CHANGELOG.md)
- [Reporting a vulnerability](SECURITY.md)

## Development

```sh
nix develop -c go vet ./...
nix develop -c go test -race ./...
nix build .#checks.x86_64-linux.join       # one virtual machine test
```

`nix flake check` also runs the two update tests. They need KVM, about 25 minutes and
10 GB of disk.

## License

[Apache-2.0](LICENSE)
