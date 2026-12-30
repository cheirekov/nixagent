# AGENTS.md — nixagent

nixagent is a Go agent for Nix machines and a hub for the administrator. It has no
external Go dependencies.

## Layout

- `cmd/nixagent` is the agent, `cmd/nixagent-monitor` the read-only monitor, `cmd/nixagentctl` the hub and command line.
- `internal/proto` holds the signed documents. Read `docs/compatibility.md` before changing them.
- `nix/` holds the packages, modules and virtual machine tests.

## Checks

```sh
nix develop -c go vet ./...
nix develop -c go test -race ./...
nix develop -c nixfmt --check flake.nix nix/*.nix
nix build .#checks.x86_64-linux.join
```

The `update` and `update-uefi-network` checks take about 25 minutes and 10 GB of disk.
Run them after changes in applying, rollback, the executor or the service network.

## Rules

- Command output, the dashboard and the guide are in Bulgarian. Code comments, commits and the README are in English.
- Keep addresses, host names and state of real machines out of this repository. When a
  sibling directory `../nixagent-context` exists, read its `docs/handoff-bg.md` first and keep them there.
- Never print keys, invitations or join codes.
- Pushing, activating a real machine and publishing notices need explicit consent.
