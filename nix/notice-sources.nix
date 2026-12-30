lib:
let
  # The agent also checks numeric port ranges and parses IPv6 addresses.
  label = "[A-Za-z0-9_-]{1,63}";
  host = "(${label}([.]${label})*[.]?|[[][0-9A-Fa-f:]{2,39}[]])(:[0-9]{1,5})?";
  path = "(/[A-Za-z0-9._~-]+)+/?";
in
lib.types.listOf (
  lib.types.strMatching "(https://${host}${path}|nostr[+]wss://${host}/[0-9a-f]{64})"
)
