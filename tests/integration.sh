#!/usr/bin/env bash
# Installs Homeguard for real and checks it. Changes accounts and firewall, so it only runs on throwaway CI machines.
# shellcheck disable=SC2329  # helpers are called through check
set -uo pipefail
[ "${CI:-}" = true ] && [ "$(id -u)" = 0 ] || { echo "Only for CI, as root"; exit 1; }
cd "$(dirname "$0")/.." || exit 1
FAILED=0
check() { local name=$1; shift; if "$@" >/tmp/out 2>&1; then echo "ok    $name"; else echo "FAIL  $name"; tail -15 /tmp/out; FAILED=1; fi; }
fails() { ! "$@"; }
code() { [ "$(curl -s -m 15 -o /dev/null -w '%{http_code}' "${@:2}")" = "$1" ]; }
as() { runuser -u "$1" -- "${@:2}"; }
soon() { for _ in $(seq 40); do "$@" && return 0; sleep 0.25; done; return 1; }   # up to 10 s
expired() { [ "$(getent shadow "$1" | cut -d: -f8)" = 1 ]; }
has_session() { loginctl list-sessions --no-legend | grep -qw "$1"; }
login() { systemd-run -q --unit="login-$1-$RANDOM" --uid="$1" -p PAMName=login -p Environment=XDG_SESSION_CLASS=user sleep 600; }
panel() { curl -sf -b /tmp/jar -c /tmp/jar -H 'X-Homeguard: 1' -d "$2" "http://127.0.0.1:8787/api/$1"; }
export HG_PASSWORD=integration-pass HG_TAILSCALE=n
P=http://127.0.0.1:3128

useradd -m kid1; useradd -m kid2
check "install" bash install.sh kid1
for s in homeguard homeguard-proxy homeguard-firewall; do check "$s is running" systemctl is-active $s; done
check "kid cannot go direct" fails as kid1 curl -s -m 5 https://example.com
check "kid cannot use IP addresses" fails as kid1 curl -s -m 5 -k https://1.1.1.1
check "kid reaches an approved site" code 200 -L -x $P https://en.wikipedia.org/wiki/Cat
check "kid reaches it from their account" as kid1 curl -sfL -m 15 -o /dev/null -x $P https://en.wikipedia.org/wiki/Cat
check "kid is refused another site" fails as kid1 curl -sf -m 10 -x $P https://example.com
check "kid cannot open the panel" fails as kid1 curl -s -m 5 http://127.0.0.1:8787/
check "kid cannot read the log or settings" fails as kid1 cat /etc/homeguard/config.json /var/lib/homeguard-proxy/seen.json
check "admin is not limited" code 200 https://example.com
check "wrong password refused" code 401 -H 'X-Homeguard: 1' -d '{"password":"nope"}' http://127.0.0.1:8787/api/login
check "sign in" panel login '{"password":"integration-pass"}'
check "approve a site" panel act '{"op":"allow","host":"example.com"}'
check "it opens at once" soon code 200 -x $P https://example.com
sleep 2
check "activity log has it" grep -q " A example.com" /var/lib/homeguard-proxy/log-"$(date +%F)".txt
check "log is private" fails as kid1 ls /var/lib/homeguard-proxy
check "GNOME lock cannot be disabled" fails as kid1 env HOME=/home/kid1 dbus-run-session -- sh -c 'gsettings writable org.gnome.desktop.lockdown disable-lock-screen | grep true'

sed -i 's/^{/{"grace": 8,/' /etc/homeguard/config.json
login kid1; check "kid session starts" soon has_session kid1
START=$(date +%s%N); panel act '{"op":"lock","on":true}' >/dev/null
check "lock takes effect" soon expired kid1
echo "      lock took $(( ($(date +%s%N) - START) / 1000000 )) ms"
check "session still open during grace" has_session kid1
sleep 12; check "kid is logged out after grace" fails has_session kid1
panel act '{"op":"lock","on":false}' >/dev/null; check "unlock lets them back" soon fails expired kid1

nft flush ruleset; sleep 13
check "firewall comes back by itself" fails as kid1 curl -s -m 5 https://example.com

HG_DESKTOP=y; export HG_DESKTOP
check "update, move to kid2, add remote desktop" bash install.sh kid2
grep -A2 -i 'remote desktop' /tmp/out | sed 's/Password:.*/Password: (hidden)/'
check "kid1 is free again" as kid1 curl -sf -m 10 -o /dev/null https://example.com
check "kid2 is limited" fails as kid2 curl -s -m 5 https://example.com
check "settings survived" grep -q example.com /etc/homeguard/config.json
rdp_up() { ss -ltnH | grep -q ':3389 '; }
check "remote desktop listens" soon rdp_up
systemctl status gnome-remote-desktop --no-pager 2>&1 | tail -8
check "remote desktop is closed outside Tailscale" fails timeout 4 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3389'

check "uninstall" bash install.sh uninstall
check "kid2 is free again" as kid2 curl -sf -m 10 -o /dev/null https://example.com
check "nothing left behind" fails ls /etc/homeguard /usr/local/sbin/homeguard /etc/dconf/db/homeguard
[ $FAILED = 0 ] || journalctl -u homeguard -u homeguard-proxy -u homeguard-firewall --no-pager | tail -40
exit $FAILED
