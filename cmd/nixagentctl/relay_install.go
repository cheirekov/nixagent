package main

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var relayNetwork = regexp.MustCompile("^[a-z0-9-]{1,40}$")
var relayHost = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")

func relayInstall(format, network, host string, id int) (string, error) {
	if !relayNetwork.MatchString(network) || !relayHost.MatchString(host) {
		return "", errors.New("проверете името на мрежата и публичния адрес")
	}
	var script string
	switch format {
	case "nixos":
		script = nixosRelay
	case "nix":
		script = unitRelay(nixPrepare, "/opt/nixagent-relay/bin/nixagent-relay --network @NETWORK@")
	case "systemd":
		script = unitRelay(downloadRelay, "/usr/local/lib/nixagent-relay/start")
	case "docker":
		script = dockerRelay()
	default:
		return "", errors.New("посочете --as nixos, nix, docker или systemd")
	}
	return strings.NewReplacer("@NETWORK@", network, "@HOST@", host, "@ID@", strconv.Itoa(id)).Replace(script + relayAfter), nil
}

const relayAfter = `
# Отворете само 44556/TCP и 44557/TCP (WSS) в защитната стена и при доставчика.
# При администратора използвайте свободно име и публичния адрес на сървъра.
# nixagentctl relay add relay@ID@ --peers tcp://@HOST@:44556,wss://@HOST@:44557
# nixagentctl notice
# nixagentctl relay list
`

const nixosRelay = `# В модул на сървъра, с inputs от specialArgs:
{ inputs, ... }:
{
  imports = [ inputs.nixagent.nixosModules.relay ];
  services.nixagent-relay = {
    enable = true;
    networks = [ "@NETWORK@" ];
  };
}
`

// Keep these options in sync with nix/relay.nix. The public network name is
// the only input. The private key of the relay is generated on the target.
const coreRelay = `exec easytier-core --network-name nixagent-relay \
  --relay-network-whitelist @NETWORK@ \
  --listeners tcp://0.0.0.0:44556 wss://0.0.0.0:44557 \
  --secure-mode true --no-tun true --bind-device false --disable-ipv6 true --disable-upnp true \
  --stun-servers "" --stun-servers-v6 "" --tcp-stun-servers "" \
  --tcp-whitelist 1 --udp-whitelist 1 \
  --rpc-portal 127.0.0.1:44991 --rpc-portal-whitelist 192.0.2.1/32 \
  --console-log-level warn`

const relayImage = "easytier/easytier:v2.7.2@sha256:80f3e387af2e84d113f73c0b266e1ecfe255ee2996bc73bb7892cc941fdae05d"

func dockerRelay() string {
	start := `set -eu
ET_NETWORK_SECRET="$(od -An -N32 -tx1 /dev/urandom | tr -d " \n")"
test "${#ET_NETWORK_SECRET}" -eq 64
export ET_NETWORK_SECRET
` + coreRelay
	compose := strings.ReplaceAll(start, "$", "$$")
	return `# Изберете един вариант. При рестарт контейнерът създава нова собствена тайна.
# За Compose копирайте от services: до реда преди COMPOSE.
docker run -d --name nixagent-relay --restart unless-stopped \
  --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m \
  --memory 128m --pids-limit 128 --cpus 0.5 --log-opt max-size=1m --log-opt max-file=2 \
  -p 44556:44556/tcp -p 44557:44557/tcp \
  --entrypoint /bin/sh ` + relayImage + ` -c '` + start + `'

# Или с docker compose (запишете в compose.yaml):
: <<'COMPOSE'
services:
  relay:
    image: ` + relayImage + `
    restart: unless-stopped
    user: "65532:65532"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs: ["/tmp:rw,noexec,nosuid,nodev,size=8m"]
    mem_limit: 128m
    pids_limit: 128
    cpus: 0.5
    logging:
      options: {max-size: "1m", max-file: "2"}
    ports: ["44556:44556/tcp", "44557:44557/tcp"]
    entrypoint: ["/bin/sh", "-c"]
    command:
      - |
        ` + strings.ReplaceAll(compose, "\n", "\n        ") + `
COMPOSE
# docker compose up -d
`
}

// Ubuntu 18.04 has systemd 237. Newer sandbox settings go in versioned
// sections of the generated unit, avoiding unknown options on old hosts.
func unitRelay(prepare, start string) string {
	return `# Изпълнете с bash като root на Linux със systemd 237 или по-нов.
set -eu
test "$(id -u)" -eq 0 || { echo "Изпълнете с root." >&2; exit 1; }
version=$(systemctl --version | awk 'NR == 1 {print $2}')
test "$version" -ge 237 || { echo "Нужен е systemd 237 или по-нов." >&2; exit 1; }
` + prepare + `unit=/etc/systemd/system/nixagent-relay.service
tmp=$(mktemp "$unit.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'UNIT'
[Unit]
Description=nixagent meeting node
After=network.target
StartLimitIntervalSec=0
[Service]
ExecStart=` + start + `
Restart=always
RestartSec=10
DynamicUser=yes
Environment=HOME=/var/lib/nixagent-relay
StateDirectory=nixagent-relay
StateDirectoryMode=0700
MemoryMax=128M
TasksMax=128
CPUQuota=50%
Nice=10
PrivateDevices=yes
NoNewPrivileges=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
UNIT
if [ "$version" -lt 238 ]; then
  echo 'CapabilityBoundingSet=CAP_NET_RAW' >> "$tmp"
  echo 'AmbientCapabilities=CAP_NET_RAW' >> "$tmp"
else
  echo 'CapabilityBoundingSet=' >> "$tmp"
fi
if [ "$version" -ge 240 ]; then
  echo 'LogRateLimitIntervalSec=1h' >> "$tmp"
  echo 'LogRateLimitBurst=60' >> "$tmp"
fi
if [ "$version" -ge 245 ]; then
  echo 'ProtectClock=yes' >> "$tmp"
  echo 'ProtectKernelLogs=yes' >> "$tmp"
fi
if [ "$version" -ge 249 ]; then
  cat >> "$tmp" <<'UNIT'
SocketBindDeny=any
SocketBindAllow=ipv4:tcp:44556
SocketBindAllow=ipv4:tcp:44557
SocketBindAllow=ipv4:tcp:44991
UNIT
fi
printf '[Install]\nWantedBy=multi-user.target\n' >> "$tmp"
chmod 644 "$tmp"
mv "$tmp" "$unit"
systemctl daemon-reload
systemctl enable nixagent-relay
systemctl restart nixagent-relay
`
}

const nixPrepare = `# Нужни са многопотребителски Nix и копие на flake на nixagent в /opt/nixagent.
test -r /opt/nixagent/flake.nix || { echo "Копирайте проекта в /opt/nixagent." >&2; exit 1; }
/nix/var/nix/profiles/default/bin/nix --extra-experimental-features 'nix-command flakes' build path:/opt/nixagent#relay --out-link /opt/nixagent-relay
`

const downloadRelay = `# Нужни са curl, unzip и sha256sum.
arch=$(uname -m)
case "$arch" in
  x86_64) sha=5778924eea15fc83f5019cbc26f578bb7d20e9e597c9306244d3561304b1329f ;;
  aarch64) sha=61e122eb92a778f8128629ebf4e606ba9f16adf1ca734e0b8a120cef0cd22234 ;;
  *) echo "Нужен е x86_64 или aarch64." >&2; exit 1 ;;
esac
release=easytier-linux-$arch-v2.7.2
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
curl -fLSs "https://github.com/EasyTier/EasyTier/releases/download/v2.7.2/$release.zip" -o "$dir/core.zip"
printf '%s  %s\n' "$sha" "$dir/core.zip" | sha256sum -c -
unzip -q "$dir/core.zip" "easytier-linux-$arch/easytier-core" -d "$dir"
target=/usr/local/lib/nixagent-relay
install -d -m 755 "$target"
install -m 755 "$dir/easytier-linux-$arch/easytier-core" "$target/core.new"
mv "$target/core.new" "$target/easytier-core"
cat > "$dir/start" <<'SCRIPT'
#!/bin/sh
set -eu
PATH=/usr/local/lib/nixagent-relay:/usr/bin:/bin
cd /var/lib/nixagent-relay
umask 077
if [ ! -s secret ]; then
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > secret.new
  test "$(wc -c < secret.new)" -eq 64
  mv secret.new secret
fi
ET_NETWORK_SECRET="$(cat secret)"
export ET_NETWORK_SECRET
` + coreRelay + `
SCRIPT
install -m 755 "$dir/start" "$target/start"
rm -rf "$dir"
`
