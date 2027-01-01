# Compatibility between versions

**Update the hub first, then the machines.**

| Combination | Result |
| --- | --- |
| New hub, older agent | Supported within 0.1. A command that the agent does not know is refused with an explanation. |
| Older hub, new agent | Not supported. The agent may send reports that the hub does not understand. |

During the 0.1 beta a release may break this rule. The changelog then says so under **Breaking**.

## Why it matters

An agent refuses a signed document with an unknown field. A new restriction is therefore
never ignored silently, but a careless new field would cut off every older machine.

## Rules for changes

1. A new field in a release, order, notice or trust document needs a new capability.
   The hub writes the field only for agents that report the capability in `capabilities`.
   A new order action follows the same rule. The agent reports its name in `capabilities`,
   and only when the machine allows it.
2. Trust and notices are shared by all machines. A new field there needs a new protocol version.
3. New fields in reports are optional, and the hub works without them.
4. A new protocol version is announced one release before the old one is removed.
5. A new key in `nixagent.json` is announced in the changelog, because other projects
   validate that file strictly.
