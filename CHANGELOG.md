# Changelog

## Unreleased

Update the hub before the machines.

- Open ports show the systemd service or container behind them.
- The history shows how much the network cards receive and send.
- `nixagentctl connections NAME` shows TCP connections by service with their speed, for a minute and only
  when the machine sets `services.nixagent.connections = true`.
- `nixagentctl relay install --network NAME` admits further networks. The systemd installation keeps
  the list in `/etc/nixagent-relay/networks`.

## 0.1.0-beta.1 — 2026-12-30

First public version.

- Reports, inventory, processes on request and a read-only dashboard.
- Machines join with a shared code and wait for the administrator's approval.
- Signed delivery from any Nix cache, applying with rollback on NixOS.
- Separate network agent, read-only monitor and root executor.
- Optional EasyTier service network, relay module and signed notices for moved relays.
- NixOS and Home Manager modules.
