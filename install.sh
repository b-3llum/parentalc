#!/usr/bin/env bash
# Homeguard installer. Run from the admin account, next to homeguard.py:
#   sudo bash install.sh             install or update
#   sudo bash install.sh uninstall   remove everything
set -euo pipefail

LIB=/usr/local/lib/homeguard
UNITS=/etc/systemd/system
DCONF=/etc/dconf
say() { printf '\n== %s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run this with sudo"

# Ask a yes/no question. An environment variable of the given name answers it in advance.
yes_to() {
  local answer=${!1:-}
  [ -n "$answer" ] || read -rp "$2 [y/N] " answer || true
  [[ $answer =~ ^[Yy] ]]
}

# grdctl can fail and still report success, so look at the port itself. The login screen may need a while.
desktop_listens() {
  for _ in $(seq 40); do
    if ss -ltnH | grep -q ':3389 '; then return 0; fi
    sleep 1
  done
  return 1
}

# GNOME's own remote login: a separate desktop for the admin, whoever is at the screen
setup_desktop() {
  local dir pass
  apt-get install -y -q gnome-remote-desktop pkexec || return 1
  /usr/local/sbin/homeguard desktop on || return 1   # closes the port to everything but Tailscale first
  dir=$(getent passwd gnome-remote-desktop | cut -d: -f6)
  pass=$(openssl rand -hex 12)
  if install -d -m 700 -o gnome-remote-desktop -g gnome-remote-desktop "$dir" "$dir/homeguard" \
    && runuser -u gnome-remote-desktop -- openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=homeguard \
         -keyout "$dir/homeguard/key.pem" -out "$dir/homeguard/cert.pem" 2>/dev/null \
    && grdctl --system rdp set-tls-key "$dir/homeguard/key.pem" \
    && grdctl --system rdp set-tls-cert "$dir/homeguard/cert.pem" \
    && printf '%s\n' "$pass" | grdctl --system rdp set-credentials homeguard \
    && grdctl --system rdp enable \
    && systemctl enable gnome-remote-desktop.service && systemctl restart gnome-remote-desktop.service \
    && desktop_listens; then
    echo
    echo "Remote desktop is on. Write this down, it is not shown again:"
    echo "  Address: this PC's Tailscale address, port 3389"
    echo "  User: homeguard   Password: $pass"
    echo "Then log in with your own admin account."
  else
    remove_desktop
    return 1
  fi
}

remove_desktop() {
  grdctl --system rdp disable || true
  grdctl --system rdp clear-credentials || true
  systemctl disable --now gnome-remote-desktop.service || true
  /usr/local/sbin/homeguard desktop off || true
}

# Run a command as the limited account
as_kid() { runuser -u "$KID" -- env HOME="$KID_HOME" "$@"; }

configured_user() {
  python3 -c 'import json;print(json.load(open("/etc/homeguard/config.json"))["user"])' 2>/dev/null || true
}

# Undo everything done to an account. Does nothing if the account is gone.
release() {
  local KID=$1 KID_HOME
  id "$KID" >/dev/null 2>&1 || return 0
  KID_HOME=$(getent passwd "$KID" | cut -d: -f6)
  chage -E -1 "$KID"
  as_kid rm -f "$KID_HOME/.config/environment.d/homeguard.conf" || true
  as_kid dbus-run-session -- gsettings set org.gnome.system.proxy mode none || true
}

# Remove the panel from Tailscale Serve, leaving anything else served from this PC alone
unserve() {
  command -v tailscale >/dev/null || return 0
  tailscale serve status --json 2>/dev/null | python3 -c '
import json, sys
web = json.load(sys.stdin).get("Web") or {}
sys.exit(not any(host.endswith(":443") and site["Handlers"].get("/", {}).get("Proxy") == "http://127.0.0.1:8787"
                 for host, site in web.items()))' 2>/dev/null || return 0
  tailscale serve --https=443 --set-path=/ off \
    || echo "Could not remove the panel from Tailscale. Run: sudo tailscale serve --https=443 --set-path=/ off"
}

if [ "${1:-}" = uninstall ]; then
  KID=$(configured_user)
  if [ -n "$KID" ]; then
    /usr/local/sbin/homeguard unwatch || true
    [ "$(/usr/local/sbin/homeguard desktop)" != on ] || remove_desktop
  fi
  systemctl disable --now homeguard homeguard-proxy homeguard-firewall 2>/dev/null || true
  nft delete table inet homeguard 2>/dev/null || true
  [ -z "$KID" ] || release "$KID"
  [ ! -f "$DCONF/profile/user" ] || sed -i '/^system-db:homeguard$/d' "$DCONF/profile/user"
  rm -rf "$DCONF/db/homeguard.d" "$DCONF/db/homeguard"
  unserve
  rm -rf "$LIB" /etc/homeguard /var/lib/homeguard /var/lib/homeguard-proxy
  rm -f /usr/local/sbin/homeguard /usr/share/applications/homeguard-ask.desktop \
        "$UNITS"/homeguard.service "$UNITS"/homeguard-proxy.service "$UNITS"/homeguard-firewall.service
  userdel homeguard-proxy 2>/dev/null || true
  systemctl daemon-reload
  say "Homeguard removed. Tailscale was left installed."
  exit 0
fi

SRC=$(cd "$(dirname "$0")" && pwd)
[ -f "$SRC/homeguard.py" ] || die "homeguard.py must be in the same folder as install.sh"

say "Which account is the limited one?"
awk -F: '$3>=1000 && $3<60000 {print "  " $1}' /etc/passwd
KID=${1:-}
[ -n "$KID" ] || read -rp "Account name: " KID
id "$KID" >/dev/null 2>&1 || die "no account called '$KID'"
[ "$(id -u "$KID")" -ge 1000 ] || die "'$KID' is a system account"
[ "$KID" != "${SUDO_USER:-}" ] || die "that is the account you are using now. Pick the limited one"
for g in sudo admin adm wheel lxd docker libvirt disk; do
  if id -nG "$KID" | tr ' ' '\n' | grep -qx "$g"; then
    die "'$KID' is in the '$g' group, which gives admin-level access. Fix with: sudo gpasswd -d $KID $g   then log that account out and rerun"
  fi
done
KID_HOME=$(getent passwd "$KID" | cut -d: -f6)

say "Installing packages"
apt-get update -q
apt-get install -y -q python3 nftables libnotify-bin curl dbus-daemon libglib2.0-bin dconf-cli openssl iproute2

say "Installing the agent"
id homeguard-proxy >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin homeguard-proxy
install -d -m 755 "$LIB" /etc/homeguard
install -d -m 700 /var/lib/homeguard
install -m 755 "$SRC/homeguard.py" "$LIB/homeguard.py"
cat > /usr/local/sbin/homeguard <<EOF
#!/bin/sh
exec /usr/bin/python3 -I $LIB/homeguard.py "\$@"
EOF
chmod 755 /usr/local/sbin/homeguard
OLD_KID=$(configured_user)
/usr/local/sbin/homeguard init "$KID"
if [ -n "$OLD_KID" ] && [ "$OLD_KID" != "$KID" ]; then
  say "Removing the limits from $OLD_KID"
  release "$OLD_KID"
fi

# Stop GNOME's screen lock from being switched off in user settings
install -d -m 755 "$DCONF/profile" "$DCONF/db/homeguard.d/locks"
printf '[org/gnome/desktop/lockdown]\ndisable-lock-screen=false\n' > "$DCONF/db/homeguard.d/00-homeguard"
echo /org/gnome/desktop/lockdown/disable-lock-screen > "$DCONF/db/homeguard.d/locks/homeguard"
[ -s "$DCONF/profile/user" ] || echo user-db:user > "$DCONF/profile/user"
grep -qx system-db:homeguard "$DCONF/profile/user" || printf '\nsystem-db:homeguard\n' >> "$DCONF/profile/user"
chmod 644 "$DCONF/profile/user" "$DCONF/db/homeguard.d/00-homeguard" "$DCONF/db/homeguard.d/locks/homeguard"
dconf update

cat > "$UNITS/homeguard-firewall.service" <<EOF
[Unit]
Description=Homeguard firewall
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target display-manager.service
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/homeguard firewall
[Install]
WantedBy=multi-user.target
EOF

cat > "$UNITS/homeguard-proxy.service" <<EOF
[Unit]
Description=Homeguard website filter
After=network.target
StartLimitIntervalSec=0
[Service]
User=homeguard-proxy
StateDirectory=homeguard-proxy
StateDirectoryMode=0700
ExecStart=/usr/local/sbin/homeguard proxy
Restart=always
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
[Install]
WantedBy=multi-user.target
EOF

cat > "$UNITS/homeguard.service" <<EOF
[Unit]
Description=Homeguard agent and control panel
After=homeguard-firewall.service systemd-logind.service
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/local/sbin/homeguard agent
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF

cat > /usr/share/applications/homeguard-ask.desktop <<EOF
[Desktop Entry]
Type=Application
Name=Ask for a website
Exec=xdg-open http://127.0.0.1:3128/
Icon=web-browser
Categories=Network;
EOF

systemctl daemon-reload
systemctl enable homeguard-firewall homeguard-proxy homeguard
systemctl restart homeguard-firewall homeguard-proxy homeguard

say "Pointing $KID's apps at the filter"
as_kid mkdir -p "$KID_HOME/.config/environment.d"
as_kid tee "$KID_HOME/.config/environment.d/homeguard.conf" >/dev/null <<EOF
http_proxy=http://127.0.0.1:3128
https_proxy=http://127.0.0.1:3128
no_proxy=localhost,127.0.0.1
EOF
as_kid dbus-run-session -- sh -c '
  gsettings set org.gnome.system.proxy.http host 127.0.0.1
  gsettings set org.gnome.system.proxy.http port 3128
  gsettings set org.gnome.system.proxy.https host 127.0.0.1
  gsettings set org.gnome.system.proxy.https port 3128
  gsettings set org.gnome.system.proxy mode manual' \
  || echo "Could not set the proxy. In $KID's Settings > Network > Proxy, choose Manual, 127.0.0.1 port 3128 for HTTP and HTTPS."

say "Remote access with Tailscale"
if ! command -v tailscale >/dev/null; then
  if yes_to HG_TAILSCALE "Tailscale is missing. Download and run its official installer?"; then
    curl -fsSL https://tailscale.com/install.sh -o /tmp/tailscale-install.sh
    sh /tmp/tailscale-install.sh
    rm -f /tmp/tailscale-install.sh
  fi
fi
if command -v tailscale >/dev/null; then
  if ! tailscale status >/dev/null 2>&1; then
    echo "If a link appears, open it and sign in with YOUR Tailscale account."
    tailscale up || echo "Tailscale sign-in did not finish. Later: sudo tailscale up"
  fi
  if tailscale debug prefs 2>/dev/null | grep -q '"RunSSH": true'; then
    echo "Remote commands (Tailscale SSH) are on. To turn them off: sudo tailscale set --ssh=false"
  elif yes_to HG_SSH "Allow remote commands on this PC from your Tailscale account (SSH)?"; then
    tailscale set --ssh || echo "Later: sudo tailscale set --ssh"
  fi
  tailscale serve --bg 8787 || echo "Later: sudo tailscale serve --bg 8787"
  tailscale serve status || true
else
  echo "Skipped. The panel only works on this PC until Tailscale is set up."
fi
if { command -v tailscale >/dev/null || [ -n "${HG_DESKTOP:-}" ]; } && [ "$(/usr/local/sbin/homeguard desktop)" != on ] \
  && yes_to HG_DESKTOP "Set up remote desktop, so you can log in to your own account from elsewhere?"; then
  setup_desktop || echo "Remote desktop could not be set up. Everything else works."
fi

say "Done"
/usr/local/sbin/homeguard status
echo "Panel on this PC: http://127.0.0.1:8787 (from the admin account)"
echo "Restart the PC now so everything starts cleanly."
