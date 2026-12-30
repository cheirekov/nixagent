# A public meeting node. It passes encrypted traffic of the listed networks on
# and has no access to it.
{
  writeShellApplication,
  coreutils,
  easytier,
}:
writeShellApplication {
  name = "nixagent-relay";
  runtimeInputs = [
    coreutils
    easytier
  ];
  text = ''
    usage() {
      echo "nixagent-relay --network ИМЕ [--network ИМЕ] [--tcp 44556] [--wss 44557]" >&2
      exit 2
    }
    networks=() tcp=44556 wss=44557
    while (( $# )); do
      [[ $# -ge 2 ]] || usage
      case "$1" in
        --network)
          # A wildcard would let strangers use this server.
          [[ "$2" =~ ^[a-z0-9-]{1,40}$ ]] || usage
          networks+=("$2") ;;
        --tcp) tcp="$2" ;;
        --wss) wss="$2" ;;
        *) usage ;;
      esac
      shift 2
    done
    [[ ''${#networks[@]} -gt 0 && "$tcp" =~ ^[0-9]{1,5}$ && "$wss" =~ ^[0-9]{1,5}$ ]] || usage

    # The relay's own secret opens nothing. It is created here and never leaves.
    dir="''${STATE_DIRECTORY:-''${XDG_STATE_HOME:-$HOME/.local/state}/nixagent-relay}"
    umask 077
    mkdir -p "$dir"
    cd "$dir"
    if [[ ! -s secret ]]; then
      od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > secret.new
      mv secret.new secret
    fi
    ET_NETWORK_SECRET="$(< secret)"
    export ET_NETWORK_SECRET
    exec easytier-core --network-name nixagent-relay \
      --relay-network-whitelist "''${networks[*]}" \
      --listeners "tcp://0.0.0.0:$tcp" "wss://0.0.0.0:$wss" \
      --secure-mode true --no-tun true --bind-device false --disable-ipv6 true --disable-upnp true \
      --stun-servers "" --stun-servers-v6 "" --tcp-stun-servers "" \
      --tcp-whitelist 1 --udp-whitelist 1 \
      --rpc-portal 127.0.0.1:44991 --rpc-portal-whitelist 192.0.2.1/32 \
      --console-log-level warn
  '';
  meta.description = "Public meeting node for the nixagent service network";
}
