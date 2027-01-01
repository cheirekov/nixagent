#!/usr/bin/env bash
# Moves the registry between this computer and a server with services.nixagent-hub.
# The signing keys are not part of it. Both hubs have to be stopped, and neither is started.
set -euo pipefail

usage() {
  echo "move-registry.sh to АДМИНИСТРАТОР@СЪРВЪР    от този компютър към сървъра" >&2
  echo "move-registry.sh back АДМИНИСТРАТОР@СЪРВЪР  обратно, с всичко ново от сървъра" >&2
  echo "Директорията тук е NIXAGENT_DIR или ~/.local/share/nixagent. На сървъра е нужен sudo без парола." >&2
  exit 2
}
fail() { echo "move-registry: $*" >&2; exit 1; }

[[ $# -eq 2 && "$1" =~ ^(to|back)$ && "$2" =~ ^[A-Za-z0-9][A-Za-z0-9._@:-]*$ ]] || usage
way=$1 server=$2
here=$(realpath -m "${NIXAGENT_DIR:-$HOME/.local/share/nixagent}")
there=/var/lib/nixagent-hub
stamp=$(date +%Y%m%d-%H%M%S)

# A list of all files with their content. The pid belongs to one computer.
# shellcheck disable=SC2016
list='cd "$1" && find . -type f ! -name network.pid -print0 | LC_ALL=C sort -z | xargs -0 sha256sum'
# remote SCRIPT [ARGUMENT...] runs a script as root on the server.
remote() {
  local script=$1
  shift
  # shellcheck disable=SC2029
  ssh -o BatchMode=yes -- "$server" "sudo -n bash -euo pipefail -c $(printf %q "$script") move $(printf '%q ' "$@")"
}

if pgrep -u "$(id -u)" -f 'nixagentctl (serve|network-serve)' >/dev/null; then
  fail "управлението тук още работи, първо го спрете"
fi
# shellcheck disable=SC2016
remote 'for u in nixagent-hub nixagent-hub-network; do
  case "$(systemctl is-active $u.service)" in
    inactive | failed) ;;
    *) echo "$u още работи на сървъра, първо го спрете" >&2; exit 1 ;;
  esac
done'

if [[ $way == to ]]; then
  [[ -s $here/hub.key && -s $here/trust.json ]] || fail "няма регистър в $here"
  for key in operator release recovery; do
    [[ ! -e $here/$key.key ]] || fail "$key.key не бива да е в регистъра"
  done
  # shellcheck disable=SC2016
  remote '[[ -d "$1" && -z "$(ls -A "$1")" ]] || { echo "$1 на сървъра липсва или не е празна" >&2; exit 1; }
    rm -rf -- "$1.incoming"; install -d -m 700 "$1.incoming"' "$there"
  # shellcheck disable=SC2016
  tar -C "$here" --exclude=./network.pid -c . | remote 'tar -x --no-same-owner -C "$1.incoming"' "$there"
  before=$(bash -euo pipefail -c "$list" list "$here")
  after=$(remote "$list" "$there.incoming")
  [[ "$before" == "$after" ]] || fail "копието се различава, нищо не е преместено"
  # From here on the old copy cannot start by itself.
  mv -T "$here" "$here.moved-$stamp"
  # shellcheck disable=SC2016
  remote 'chown -R nixagent-hub:nixagent-hub "$1.incoming"; chmod 700 "$1.incoming"; sync -f "$1.incoming"
    rmdir "$1"; mv -T "$1.incoming" "$1"' "$there"
  echo "Регистърът е на сървъра. Старото копие е в $here.moved-$stamp, не го пускайте."
  echo "Пуснете на сървъра: systemctl start nixagent-hub nixagent-hub-network"
else
  [[ ! -e $here ]] || fail "$here вече съществува"
  # shellcheck disable=SC2016
  remote '[[ -s "$1/hub.key" && -s "$1/trust.json" ]] || { echo "няма регистър на сървъра" >&2; exit 1; }' "$there"
  incoming=$(mktemp -d "$here.incoming-XXXXXX")
  # shellcheck disable=SC2016
  remote 'tar -C "$1" --exclude=./network.pid -c .' "$there" | tar -x --no-same-owner -C "$incoming"
  before=$(remote "$list" "$there")
  after=$(bash -euo pipefail -c "$list" list "$incoming")
  [[ "$before" == "$after" ]] || fail "копието в $incoming се различава, нищо не е преместено"
  # shellcheck disable=SC2016
  remote 'mv -T "$1" "$1.moved-$2"; install -d -m 700 -o nixagent-hub -g nixagent-hub "$1"' "$there" "$stamp"
  chmod 700 "$incoming"
  mv -T "$incoming" "$here"
  echo "Регистърът е в $here. Старото копие на сървъра е в $there.moved-$stamp, не го пускайте."
fi
