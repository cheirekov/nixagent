# Changelog

## Unreleased

- Support sessions: `ssh acme-office 'command'`, file copies and `ssh -L` through the hub to a machine without an open
  port. A separate sshd runs only while the administrator is connected, for at most 30 minutes. Off until the machine
  sets `services.nixagent.session.enable = true`. `nixagentctl ssh-config NAME` prints the settings for ssh. Update the hub
  before the machines.
- A machine with a synchronized clock decides by itself whether an order has expired. Other machines use the time of
  the hub, which can no longer go back or stand still. The clock of the administrator has to be right.
- A new order to stage or apply cancels older ones still waiting on the machine.
- The registry can live on a server while the signing keys stay with the administrator. Commands reach it with
  `--hub ssh://nixagent-hub@HOST`.
- The NixOS module `services.nixagent-hub` runs the hub and its side of the service network as a separate user. The SSH
  keys in `authorizedKeys` can run only `nixagentctl registry`.
- `scripts/move-registry.sh` moves the registry to that server and back and compares both copies.

## 0.1.0-beta.2 — 2026-12-31

Update the hub before the machines.

- Open ports show the systemd service or container behind them.
- The history shows how much the network cards receive and send.
- `nixagentctl connections NAME` shows TCP connections by service with their speed, for a minute and only
  when the machine sets `services.nixagent.connections = true`.
- `nixagentctl relay install --network NAME` admits further networks. The systemd installation keeps
  the list in `/etc/nixagent-relay/networks`.
- `nixagentctl relay install` explains which variant fits a server. `--as linux` is the new name of `--as systemd`, which
  still works. The script names missing tools, checks that the service runs and shows the firewall command.
  The NixOS variant prints a complete module file with the flake steps.
- The relay installer works on Fedora with SELinux. The program moved to `/usr/local/libexec/nixagent-relay`. Running
  the new script on an existing relay moves it and keeps its networks.

## 0.1.0-beta.1 — 2026-12-30

First public version.

- Reports, inventory, processes on request and a read-only dashboard.
- Machines join with a shared code and wait for the administrator's approval.
- Signed delivery from any Nix cache, applying with rollback on NixOS.
- Separate network agent, read-only monitor and root executor.
- Optional EasyTier service network, relay module and signed notices for moved relays.
- NixOS and Home Manager modules.
