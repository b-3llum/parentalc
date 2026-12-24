#!/usr/bin/env bash
# Installs Homeguard for real and checks it. Changes accounts and firewall, so it only runs on throwaway CI machines.
# shellcheck disable=SC2329,SC2016,SC2013  # helpers are called through check; inner scripts are quoted on purpose
set -uo pipefail
[ "${CI:-}" = true ] && [ "$(id -u)" = 0 ] || { echo "Only for CI, as root"; exit 1; }
cd "$(dirname "$0")/.." || exit 1
PART=${1:-core}   # core, desktop or translate
FAILED=0
check() { local name=$1; shift; if "$@" >/tmp/out 2>&1; then echo "ok    $name"; else echo "FAIL  $name"; tail -15 /tmp/out; FAILED=1; fi; }
fails() { ! "$@"; }
code() { [ "$(curl -s -m 15 -o /dev/null -w '%{http_code}' "${@:2}")" = "$1" ]; }
as() { runuser -u "$1" -- "${@:2}"; }
soon() { for _ in $(seq 40); do "$@" && return 0; sleep 0.25; done; return 1; }   # up to 10 s
eventually() { soon "$@" || soon "$@" || soon "$@" || soon "$@"; }   # up to 40 s
expired() { [ "$(getent shadow "$1" | cut -d: -f8)" = 1 ]; }
has_session() { loginctl list-sessions --no-legend | grep -qw "$1"; }
login() { systemd-run -q --unit="login-$1-$RANDOM" --uid="$1" -p PAMName=login -p Environment=XDG_SESSION_CLASS=user "${2:-sleep}" 600; }
panel() { curl -sf -b /tmp/jar -c /tmp/jar -H 'X-Homeguard: 1' -d "$2" "http://127.0.0.1:8787/api/$1"; }
export HG_PASSWORD=integration-pass HG_TAILSCALE=n
P=http://127.0.0.1:3128

# The default hours end at 21:00, and these tests must pass at any time of day
all_day() { sed -i 's/"09:00"/"00:00"/; s/"21:00"/"23:59"/' /etc/homeguard/config.json; homeguard unlock; soon fails expired kid1; }
finish() {
  [ $FAILED = 0 ] || journalctl -u 'homeguard*' -u gdm -u gnome-remote-desktop --no-pager | tail -60
  exit $FAILED
}
rdp_up() { ss -ltnH | grep -q ':3389 '; }
useradd -m kid1; useradd -m kid2

if [ "$PART" = translate ]; then
  : > /etc/environment   # the CI image points every login at its own user's folders
  check "install" bash install.sh kid1
  check "open all day" all_day
  check "sign in" panel login '{"password":"integration-pass"}'
  DRIVER=$(command -v geckodriver || echo "${GECKOWEBDRIVER:-/usr/local/share/gecko_driver}/geckodriver")
  cp tests/translate.py /tmp/translate.py
  translate() {
    runuser -u kid1 -- env -i HOME=/home/kid1 PATH="$PATH" "$DRIVER" --allow-system-access >/tmp/driver 2>&1 &
    runuser -u kid1 -- env -i HOME=/home/kid1 PATH="$PATH" timeout 240 python3 /tmp/translate.py
    local result=$?
    pkill -u kid1; sleep 1
    [ "$result" = 0 ] || tail -5 /tmp/driver
    return "$result"
  }
  check "switch translation on" panel act '{"op":"bundle","id":"translate","on":true}'
  check "Firefox translates a page to French" translate
  cut -c1-900 /tmp/out
  for h in $(sed -n 's/^hosts: //p' /tmp/out); do echo "      $(curl -s -m 8 -o /dev/null -w '%{http_connect}' -x $P "https://$h/") $h"; done
  check "Google Translate stays closed" fails curl -sf -m 5 -x $P https://translate.google.com/
  finish
fi

if [ "$PART" = desktop ]; then
  export DEBIAN_FRONTEND=noninteractive HG_DESKTOP=y HG_SSH=n
  echo 'man-db man-db/auto-update boolean false' | debconf-set-selections
  # The package servers sometimes stall, so downloads get a time limit and a second and third try
  printf 'Acquire::Retries "3";\nAcquire::http::Timeout "15";\nAcquire::https::Timeout "15";\n' > /etc/apt/apt.conf.d/99timeouts
  tries() { local n; for n in 1 2 3; do echo "      apt-get $3, try $n"; timeout -k 5 "$@" >/tmp/apt 2>&1 && return 0; tail -3 /tmp/apt; done; return 1; }
  GNOME=(gdm3 gnome-shell gnome-remote-desktop gnome-keyring libpam-gnome-keyring pipewire wireplumber)
  tries 60 apt-get update -q
  tries 120 apt-get install -y -q --no-install-recommends --download-only "${GNOME[@]}"
  apt-get install -y -q --no-install-recommends "${GNOME[@]}" >/tmp/apt 2>&1 || tail -20 /tmp/apt
  : > /etc/environment   # the CI image points every login at its own user's folders
  mkdir -p /etc/systemd/system/gnome-remote-desktop.service.d
  printf '[Service]\nEnvironment=G_MESSAGES_DEBUG=all\n' > /etc/systemd/system/gnome-remote-desktop.service.d/debug.conf
  systemctl start gdm || true
  # Stand-in for Tailscale: only gives an address
  printf '#!/bin/sh\n[ "$1" != ip ] || echo 100.64.0.1\n' > /usr/local/bin/tailscale; chmod +x /usr/local/bin/tailscale
  check "install with remote desktop" bash install.sh kid1
  check "open all day" all_day
  check "remote desktop listens" eventually rdp_up
  rdp_up || { grdctl --system status; busctl tree org.gnome.DisplayManager; ls -la ~gnome-remote-desktop/homeguard; }
  closed() { ! timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1"; }
  check "it is closed outside Tailscale" closed 3389
  # A real GNOME session for the kid, without a monitor
  cat > /tmp/session.sh <<'EOS'
printf kidpass | gnome-keyring-daemon --unlock --components=secrets
systemctl --user start pipewire wireplumber
exec gnome-shell --headless --virtual-monitor 1280x720
EOS
  systemd-run -q --unit=kid-gnome --uid=kid1 -p PAMName=login -p Environment=XDG_SESSION_CLASS=user \
    -p Environment=XDG_SESSION_TYPE=wayland bash -c \
    'export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus; . /tmp/session.sh'
  shell_up() { runuser -u kid1 -- env XDG_RUNTIME_DIR="/run/user/$(id -u kid1)" busctl --user status org.gnome.Mutter.RemoteDesktop; }
  check "GNOME session starts" eventually shell_up
  loginctl list-sessions --no-legend
  check "message on the screen" eventually homeguard message 'Dinner in 10 minutes $(id) <b>&'
  runuser -u kid1 -- env XDG_RUNTIME_DIR="/run/user/$(id -u kid1)" timeout 20 busctl --user monitor org.freedesktop.Notifications >/tmp/notices 2>&1 &
  sleep 2; check "approve a site while they are logged in" homeguard allow approved.example.org
  check "they are told it is approved" soon grep -q "approved.example.org is open now" /tmp/notices
  check "watch the screen" homeguard watch
  sed 's/password:.*/password: (hidden)/' /tmp/out | tail -2
  kid_port() { ss -ltnHe | grep -q "uid:$(id -u kid1) "; }
  check "kid's sharing listens" kid_port
  check "kid's sharing is closed outside Tailscale" closed 3390
  check "stop watching" homeguard unwatch
  check "kid's sharing stopped" soon fails kid_port
  [ $FAILED = 0 ] || { journalctl -u kid-gnome --no-pager | tail -25; journalctl _UID="$(id -u kid1)" --no-pager | tail -40; }
  check "uninstall" bash install.sh uninstall
  check "remote desktop is off" fails rdp_up
  finish
fi

if [ -d /tmp/python-version ]; then   # update from the Python version: settings and password must carry over
  check "install the old Python version" bash /tmp/python-version/install.sh kid1
  homeguard allow kept.example.org >/dev/null
fi
check "install" bash install.sh kid1
check "open all day" all_day
check "old settings survived" grep -q kept.example.org /etc/homeguard/config.json
is_program() { [ "$(head -c 4 "$1" | tail -c 3)" = ELF ]; }
check "it is the Go version" is_program /usr/local/sbin/homeguard
echo "      memory: $(for s in homeguard homeguard-proxy; do ps -o rss= -p "$(systemctl show -P MainPID $s)"; done | xargs) KB"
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

check "open every site for a while" homeguard open 5
check "another site opens" soon code 200 -x $P https://example.org
check "but not this PC" fails curl -sf -m 5 -x $P http://127.0.0.1:8787/
check "close them again" homeguard open 0
check "it is refused again" fails curl -sf -m 5 -x $P https://example.org

# A real notification, to a random topic that nobody else reads
panel act '{"op":"notify","mode":"names"}' >/dev/null; sleep 6
TOPIC=$(sed -n 's/.*"topic": *"\([^"]*\)".*/\1/p' /etc/homeguard/config.json)
arrives() { for _ in $(seq 16); do curl -s -m 10 "https://ntfy.sh/$TOPIC/json?poll=1" | tee /dev/stderr | grep -q "$1" && return 0; sleep 5; done; return 1; }
check "send a test notification" panel act '{"op":"testnotify"}'
check "it arrives" arrives "notifications work"
curl -s -m 5 -o /dev/null -x $P https://blocked-by-homeguard.example.net
check "a blocked site is reported" arrives "Tried to open: .*blocked-by-homeguard.example.net"
panel act '{"op":"notify","mode":"off"}' >/dev/null

sed -i 's/^{/{"grace": 8,/' /etc/homeguard/config.json
install -o kid1 -m 755 "$(readlink -f "$(command -v gnusleep || command -v sleep)")" /home/kid1/sleep
printf '[Desktop Entry]\nName=Test Game\n' > /usr/share/applications/test-game.desktop
login kid1 /home/kid1/sleep; check "kid session starts" soon has_session kid1
stats_line() { grep -Eq '^[0-9]+ [0-9]+ [0-9.]+ [1-9][0-9.]* [0-9.]+ [0-9]+$' /var/lib/homeguard/stats-"$(date +%F)".txt; }
check "statistics are recorded" eventually stats_line
cat /var/lib/homeguard/stats-*.txt
check "statistics are private" fails as kid1 ls /var/lib/homeguard
sleep 1; panel_get() { curl -sf -b /tmp/jar "http://127.0.0.1:8787/api/$1"; }
panel_get apps > /tmp/apps; cut -c1-300 /tmp/apps
check "app list: running" grep -q '"running":\[[^]]*"/home/kid1/' /tmp/apps
check "app list: own folder, newest first" grep -q '"own":\["sleep"' /tmp/apps
check "app list: installed" grep -q '"installed":\[[^]]*"Test Game"' /tmp/apps
panel_get 'stats?days=7' > /tmp/stats; cut -c1-300 /tmp/stats
check "statistics: sites" grep -q '"opened":\[[^]]*"example.com"' /tmp/stats
check "statistics: computer" grep -Eq '"mem":\[[^]]*[1-9]' /tmp/stats
check "app list needs signing in" code 401 http://127.0.0.1:8787/api/apps
START=$(date +%s%N); panel act '{"op":"lock","on":true}' >/dev/null
check "lock takes effect" soon expired kid1
echo "      lock took $(( ($(date +%s%N) - START) / 1000000 )) ms"
check "session still open during grace" has_session kid1
sleep 12; check "kid is logged out after grace" fails has_session kid1
panel act '{"op":"lock","on":false}' >/dev/null; check "unlock lets them back" soon fails expired kid1

nft flush ruleset; sleep 13
check "firewall comes back by itself" fails as kid1 curl -s -m 5 https://example.com

check "update and move to kid2" bash install.sh kid2
check "kid1 is free again" as kid1 curl -sf -m 10 -o /dev/null https://example.com
check "kid2 is limited" fails as kid2 curl -s -m 5 https://example.com
check "settings survived" grep -q example.com /etc/homeguard/config.json

check "uninstall" bash install.sh uninstall
check "kid2 is free again" as kid2 curl -sf -m 10 -o /dev/null https://example.com
check "nothing left behind" fails ls /etc/homeguard /usr/local/sbin/homeguard /etc/dconf/db/homeguard
finish
