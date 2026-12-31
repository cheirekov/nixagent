package main

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cheirekov/nixagent/internal/agent"
)

var relayNetwork = regexp.MustCompile("^[a-z0-9-]{1,40}$")
var relayHost = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")

// relayInstall prints the steps for a new server. The first network is the one
// of this hub. The others only use the same server and see nothing of it.
func relayInstall(format string, networks []string, host string, id int) (string, error) {
	if len(networks) == 0 || len(networks) > 32 || !relayHost.MatchString(host) {
		return "", errors.New("проверете публичния адрес и броя на мрежите, най-много 32")
	}
	for i, n := range networks {
		// A wildcard would let strangers use the server.
		if !relayNetwork.MatchString(n) || slices.Contains(networks[:i], n) {
			return "", errors.New("името на мрежата е от малки латински букви, цифри и тире, до 40 знака, без повторения")
		}
	}
	var script string
	switch format {
	case "nixos":
		script = nixosRelay
	case "nix":
		script = unitRelay(nixPrepare, "/opt/nixagent-relay/bin/nixagent-relay --network @FLAGS@")
	case "linux", "systemd":
		script = unitRelay(downloadRelay, "/usr/local/libexec/nixagent-relay/start")
	case "docker":
		script = dockerRelay()
	default:
		return "", errors.New("посочете --as nixos, linux, docker или nix")
	}
	flake := "github:cheirekov/nixagent"
	if agent.AgentVersion != "dev" {
		flake += "/v" + agent.AgentVersion
	}
	return strings.NewReplacer("@FLAKE@", flake, "@LIST@", strings.Join(networks, " "), "@LINES@", strings.Join(networks, "\n"),
		"@FLAGS@", strings.Join(networks, " --network "), "@NIX@", strings.Join(networks, `" "`), "@HOST@", host, "@ID@", strconv.Itoa(id)).Replace(script + relayAfter), nil
}

// relayChoice answers which installation fits a server.
const relayChoice = `Изберете според сървъра. Ако не знаете какъв е, изпълнете на него: cat /etc/os-release

  NixOS (ID=nixos)                             --as nixos
  Ubuntu, Debian, Fedora, openSUSE и подобни   --as linux
  Linux, на който предпочитате Docker          --as docker
  Друг Linux с инсталиран Nix                  --as nix

Пример за Ubuntu, Fedora или openSUSE:
  nixagentctl relay install --as linux --host meet.example.com > relay.sh
  scp relay.sh root@meet.example.com:
  ssh root@meet.example.com bash relay.sh
Ако влизате с обикновен потребител: ssh -t ПОТРЕБИТЕЛ@meet.example.com sudo bash relay.sh

Командата install само печата. Нищо не се променя, докато не изпълните стъпките на сървъра.
`

const relayAfter = `
# Отворете 44556/TCP и 44557/TCP (WSS) в защитната стена и при доставчика.
# После при администратора, със свободно име и публичния адрес на сървъра:
# nixagentctl relay add relay@ID@ --peers tcp://@HOST@:44556,wss://@HOST@:44557
# nixagentctl notice
# nixagentctl relay list
`

const nixosRelay = `# Запишете този файл като nixagent-relay.nix до flake.nix на сървъра. Във flake.nix добавете:
#
#   inputs.nixagent.url = "@FLAKE@";
#
#   outputs = { nixpkgs, nixagent, ... }: {
#     nixosConfigurations.ИМЕ = nixpkgs.lib.nixosSystem {
#       modules = [
#         ./configuration.nix
#         nixagent.nixosModules.relay
#         ./nixagent-relay.nix
#       ];
#     };
#   };
#
# Ако конфигурацията е в git, първо изпълнете git add nixagent-relay.nix. После:
#   sudo nixos-rebuild switch --flake .#ИМЕ
#   systemctl status nixagent-relay
#
# Без flake.nix добавете ./nixagent-relay.nix в imports на configuration.nix и сложете в този файл:
#   imports = [ (builtins.getFlake "@FLAKE@").nixosModules.relay ];
# За това в nix.settings.experimental-features трябва да има "nix-command" и "flakes".
#
# Модулът сам отваря двата порта в защитната стена на NixOS.
{
  services.nixagent-relay = {
    enable = true;
    networks = [ "@NIX@" ];
  };
}
`

// Keep these options in sync with nix/relay.nix. The public network name is
// the only input. The private key of the relay is generated on the target.
const coreRelay = `exec easytier-core --network-name nixagent-relay \
  --relay-network-whitelist "$networks" \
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
networks="@LIST@"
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
# A service that fails waits ten seconds before it restarts and is not active then.
sleep 5
if ! systemctl is-active --quiet nixagent-relay; then
  echo "Услугата не тръгна. Последните редове от дневника:" >&2
  journalctl -u nixagent-relay -n 15 --no-pager >&2
  exit 1
fi
# The place used before 0.1.0-beta.2.
rm -rf /usr/local/lib/nixagent-relay
echo "Услугата nixagent-relay работи и ще тръгва при всяко включване."
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  echo "Отворете портовете: ufw allow 44556:44557/tcp"
elif systemctl is-active --quiet firewalld; then
  echo "Отворете портовете: firewall-cmd --permanent --add-port=44556-44557/tcp && firewall-cmd --reload"
fi
cat <<'NEXT'
Ако доставчикът има своя защитна стена, отворете 44556/TCP и 44557/TCP и там.
После при администратора:
  nixagentctl relay add relay@ID@ --peers tcp://@HOST@:44556,wss://@HOST@:44557
  nixagentctl notice
  nixagentctl relay list
NEXT
`
}

const nixPrepare = `# Нужни са многопотребителски Nix и копие на flake на nixagent в /opt/nixagent.
test -r /opt/nixagent/flake.nix || { echo "Копирайте проекта в /opt/nixagent." >&2; exit 1; }
/nix/var/nix/profiles/default/bin/nix --extra-experimental-features 'nix-command flakes' build path:/opt/nixagent#relay --out-link /opt/nixagent-relay
`

const downloadRelay = `missing=
for tool in curl unzip sha256sum; do
  command -v "$tool" >/dev/null || missing="$missing $tool"
done
if [ -n "$missing" ]; then
  echo "Липсва:$missing. Инсталирайте и пуснете скрипта отново:" >&2
  packages=$(echo "$missing" | sed 's/sha256sum/coreutils/')
  if command -v apt-get >/dev/null; then echo "  apt-get update && apt-get install$packages" >&2
  elif command -v dnf >/dev/null; then echo "  dnf install$packages" >&2
  elif command -v zypper >/dev/null; then echo "  zypper install$packages" >&2
  fi
  exit 1
fi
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
# SELinux on Fedora lets programs in libexec unpack themselves, as this one does. In lib they crash.
target=/usr/local/libexec/nixagent-relay
command -v restorecon >/dev/null || restorecon() { :; }
install -d -m 755 "$target"
install -m 755 "$dir/easytier-linux-$arch/easytier-core" "$target/core.new"
mv "$target/core.new" "$target/easytier-core"
# Имената на допуснатите мрежи, по едно на ред. Повторна инсталация не ги променя.
install -d -m 755 /etc/nixagent-relay
if [ ! -e /etc/nixagent-relay/networks ]; then
  cat > /etc/nixagent-relay/networks <<'NETWORKS'
@LINES@
NETWORKS
  chmod 644 /etc/nixagent-relay/networks
fi
cat > "$dir/start" <<'SCRIPT'
#!/bin/sh
set -eu
PATH=/usr/local/libexec/nixagent-relay:/usr/bin:/bin
cd /var/lib/nixagent-relay
umask 077
if [ ! -s secret ]; then
  od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > secret.new
  test "$(wc -c < secret.new)" -eq 64
  mv secret.new secret
fi
ET_NETWORK_SECRET="$(cat secret)"
export ET_NETWORK_SECRET
list=/etc/nixagent-relay/networks
if grep -Evq '^([a-z0-9-]{1,40})?$' "$list"; then
  echo "Невалидно име на мрежа в $list." >&2
  exit 1
fi
networks="$(grep . "$list" | sort -u | tr '\n' ' ')"
networks="${networks% }"
test -n "$networks" || { echo "Няма мрежи в $list." >&2; exit 1; }
` + coreRelay + `
SCRIPT
install -m 755 "$dir/start" "$target/start"
restorecon -R "$target"
rm -rf "$dir"
`
